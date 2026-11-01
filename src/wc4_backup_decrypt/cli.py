from __future__ import annotations

import argparse
import getpass
import io
import re
import sys
import tarfile
from pathlib import Path, PurePosixPath

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

HEADER_SIZE = 128
FOOTER_SIZE = 128
NONCE_OFFSET = 19
NONCE_SIZE = 12
TAG_OFFSET = 10
TAG_SIZE = 16


class BackupError(Exception):
    """An invalid container, key, or archive member."""


def read_key(key_file: Path | None) -> bytes:
    if key_file is None:
        text = getpass.getpass("AES-128 密钥（32 位十六进制）: ").strip()
        if not text:
            raise BackupError("未提供密钥。")
        return parse_key(text.encode("ascii", errors="strict"))

    try:
        raw = key_file.read_bytes()
    except OSError as exc:
        raise BackupError(f"无法读取密钥文件：{key_file}（{exc}）") from exc
    if len(raw) == 16:
        return raw
    return parse_key(raw)


def parse_key(raw: bytes) -> bytes:
    try:
        text = raw.decode("ascii").strip()
    except UnicodeDecodeError as exc:
        raise BackupError("密钥文件必须包含 16 字节原始密钥或 32 位十六进制密钥。") from exc
    text = text.removeprefix("0x").removeprefix("0X").replace(" ", "").replace(":", "").replace("-", "")
    if len(text) != 32 or not re.fullmatch(r"[0-9a-fA-F]{32}", text):
        raise BackupError("AES-128 密钥必须是 16 字节原始数据或 32 位十六进制文本。")
    return bytes.fromhex(text)


def decrypt_container(data: bytes, key: bytes) -> bytes:
    if len(data) < HEADER_SIZE + FOOTER_SIZE:
        raise BackupError("文件短于 RMFH/RMFT 封装的 256 字节最小长度。")
    if data[:4] != b"RMFH":
        raise BackupError("文件头标记不是 RMFH。")
    footer = data[-FOOTER_SIZE:]
    if footer[:4] != b"RMFT":
        raise BackupError("文件尾部 128 字节中未找到 RMFT 标记。")

    nonce = data[NONCE_OFFSET:NONCE_OFFSET + NONCE_SIZE]
    ciphertext = data[HEADER_SIZE:-FOOTER_SIZE]
    tag = footer[TAG_OFFSET:TAG_OFFSET + TAG_SIZE]
    try:
        return AESGCM(key).decrypt(nonce, ciphertext + tag, None)
    except InvalidTag as exc:
        raise BackupError("GCM 完整性校验失败；密钥不匹配或备份文件已损坏。") from exc


def output_relative_path(relative: Path) -> Path:
    name = relative.name
    if name.endswith(".tar.enc"):
        name = name[:-4]
    elif relative.parts and relative.parts[-2:-1] in (("ChatPackage",), ("Index",)):
        name += ".pb"
    else:
        name += ".dec"
    return relative.with_name(name)


def safe_extract_tar(payload: bytes, destination: Path) -> int:
    """Extract regular files and directories only, rejecting traversal and links."""
    count = 0
    root = destination.resolve()
    try:
        with tarfile.open(fileobj=io.BytesIO(payload), mode="r:*") as archive:
            for member in archive:
                name = member.name.replace("\\", "/")
                path = PurePosixPath(name)
                if name in (".", "./") and member.isdir():
                    continue
                if "\0" in name or path.is_absolute() or not path.parts or any(part in ("", ".", "..") for part in path.parts):
                    raise BackupError(f"tar 中存在不安全路径：{member.name!r}")
                if not (member.isdir() or member.isfile()):
                    raise BackupError(f"tar 中存在不支持的链接或特殊文件：{member.name!r}")
                target = root.joinpath(*path.parts)
                if not target.resolve(strict=False).is_relative_to(root):
                    raise BackupError(f"tar 路径越过解包目录：{member.name!r}")
                if member.isdir():
                    target.mkdir(parents=True, exist_ok=True)
                    continue
                target.parent.mkdir(parents=True, exist_ok=True)
                source = archive.extractfile(member)
                if source is None:
                    raise BackupError(f"无法读取 tar 成员：{member.name!r}")
                with source, target.open("xb") as output:
                    while chunk := source.read(1024 * 1024):
                        output.write(chunk)
                count += 1
    except tarfile.TarError as exc:
        raise BackupError("媒体文件已解密，但 tar 归档格式无效。") from exc
    return count


def decrypt_backup(source: Path, destination: Path, key: bytes, extract_media: bool) -> tuple[int, int]:
    source = source.expanduser().resolve()
    destination = destination.expanduser().resolve()
    if not source.is_dir():
        raise BackupError(f"备份路径必须是目录：{source}")
    if source == destination or source in destination.parents or destination in source.parents:
        raise BackupError("输出目录不能与备份目录相同，也不能嵌套在备份目录中或反向包含。")
    if destination.exists():
        raise BackupError(f"输出目录已存在，请选择一个新目录：{destination}")

    files = sorted(p for p in source.rglob("*") if p.is_file() and not p.is_symlink())
    encrypted = []
    for path in files:
        try:
            with path.open("rb") as stream:
                if stream.read(4) == b"RMFH":
                    encrypted.append(path)
        except OSError as exc:
            raise BackupError(f"无法读取文件：{path}（{exc}）") from exc
    if not encrypted:
        raise BackupError("目录中未找到 RMFH 文件。")

    destination.mkdir(parents=True)
    succeeded = 0
    extracted = 0
    try:
        for index, path in enumerate(encrypted, 1):
            relative = path.relative_to(source)
            output_relative = output_relative_path(relative)
            target = destination / output_relative
            target.parent.mkdir(parents=True, exist_ok=True)
            try:
                plaintext = decrypt_container(path.read_bytes(), key)
            except (OSError, BackupError) as exc:
                raise BackupError(f"解密失败：{relative}（{exc}）") from exc
            with target.open("xb") as stream:
                stream.write(plaintext)
            succeeded += 1
            if extract_media and relative.parts[-1].endswith(".tar.enc"):
                media_dir = target.with_suffix("")
                extracted += safe_extract_tar(plaintext, media_dir)
            print(f"[{index}/{len(encrypted)}] 已解密：{relative}")
    except Exception:
        # Keep no partial plaintext tree after a bad key, damaged input, or unsafe archive.
        import shutil

        shutil.rmtree(destination, ignore_errors=True)
        raise
    return succeeded, extracted


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="wc4-decrypt",
        description="离线解密微信 4 手机备份中的 RMFH/RMFT 文件，并可安全解包媒体 tar。",
    )
    parser.add_argument("backup", type=Path, help="备份根目录，通常是 wxid_* 目录或其父目录")
    parser.add_argument("-o", "--output", type=Path, help="新建的解密输出目录；默认在备份旁创建 decrypted_backup")
    parser.add_argument("--key-file", type=Path, help="密钥文件：16 字节原始密钥或 32 位十六进制文本；省略时安全提示输入")
    parser.add_argument("--extract-media", action="store_true", help="在保存解密后的 .tar 后，将普通文件安全解包至对应目录")
    parser.add_argument("--version", action="version", version="wc4-decrypt 0.1.0")
    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    source = args.backup.expanduser().resolve()
    output = args.output or source.parent / "decrypted_backup"
    try:
        key = read_key(args.key_file)
        count, extracted = decrypt_backup(source, output, key, args.extract_media)
    except (BackupError, OSError, UnicodeEncodeError) as exc:
        print(f"错误：{exc}", file=sys.stderr)
        return 2
    print(f"完成：解密 {count} 个文件，输出目录：{output.expanduser().resolve()}")
    if args.extract_media:
        print(f"媒体归档文件已解包：{extracted} 个普通文件。")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
