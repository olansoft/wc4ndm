from __future__ import annotations

import argparse
from collections import defaultdict
from contextlib import contextmanager
import getpass
import io
import json
import logging
import os
import re
import sys
import tarfile
from pathlib import Path, PurePosixPath

from . import __version__
from .layout import LayoutError, require_unit

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from tqdm import tqdm

logger = logging.getLogger(__name__)

HEADER_SIZE = 128
FOOTER_SIZE = 128
KEY_ID_OFFSET = 11
KEY_ID_SIZE = 8
NONCE_OFFSET = 19
NONCE_SIZE = 12
TAG_OFFSET = 10
TAG_SIZE = 16
VALID_KEY_LENGTHS = (16, 24, 32)


class BackupError(Exception):
    """An invalid container, key, or archive member."""


class TqdmLoggingHandler(logging.Handler):
    """Emit log records through tqdm.write so progress bars stay intact."""

    def emit(self, record: logging.LogRecord) -> None:
        try:
            tqdm.write(self.format(record), file=sys.stderr)
        except Exception:
            self.handleError(record)


@contextmanager
def check_key_logging(log_file: Path | None):
    """Route INFO+ logs through tqdm, and optionally write DEBUG+ logs to a new file."""
    prev_level = logger.level
    logger.setLevel(logging.DEBUG if log_file is not None else logging.INFO)
    logger.propagate = False
    if not any(isinstance(h, TqdmLoggingHandler) for h in logger.handlers):
        handler = TqdmLoggingHandler()
        handler.setLevel(logging.INFO)
        handler.setFormatter(logging.Formatter("%(levelname)s: %(message)s"))
        logger.addHandler(handler)
    stream = None
    file_handler = None
    if log_file is not None:
        try:
            fd = os.open(log_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            stream = os.fdopen(fd, "w", encoding="utf-8", newline="\n")
        except OSError as exc:
            logger.setLevel(prev_level)
            raise BackupError(f"无法创建日志文件：{log_file}（{exc}）") from exc
        file_handler = logging.StreamHandler(stream)
        file_handler.setLevel(logging.DEBUG)
        file_handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s: %(message)s"))
        logger.addHandler(file_handler)
    try:
        yield
    finally:
        if file_handler is not None:
            file_handler.flush()
            logger.removeHandler(file_handler)
            file_handler.close()
        if stream is not None:
            stream.close()
        logger.setLevel(prev_level)


def read_key(key_file: Path | None) -> bytes:
    if key_file is None:
        text = getpass.getpass("AES-GCM 密钥（32/48/64 位十六进制）: ").strip()
        if not text:
            raise BackupError("未提供密钥。")
        return parse_key(text.encode("ascii", errors="strict"))

    try:
        raw = key_file.read_bytes()
    except OSError as exc:
        raise BackupError(f"无法读取密钥文件：{key_file}（{exc}）") from exc
    if len(raw) in VALID_KEY_LENGTHS:
        return raw
    return parse_key(raw)


def parse_key(raw: bytes) -> bytes:
    try:
        text = raw.decode("ascii").strip()
    except UnicodeDecodeError as exc:
        raise BackupError("密钥文件必须包含 16/24/32 字节原始密钥或 32/48/64 位十六进制密钥。") from exc
    text = text.removeprefix("0x").removeprefix("0X").replace(" ", "").replace(":", "").replace("-", "")
    if len(text) not in (32, 48, 64) or not re.fullmatch(r"[0-9a-fA-F]+", text):
        raise BackupError("AES-GCM 密钥必须是 16/24/32 字节原始数据或 32/48/64 位十六进制文本。")
    return bytes.fromhex(text)


def load_key_map(path: Path) -> dict[int, bytes]:
    """Load a ``key_id -> key`` mapping from a probe JSONL file."""
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise BackupError(f"无法读取密钥映射文件：{path}（{exc}）") from exc

    key_map: dict[int, bytes] = {}
    for line_no, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError as exc:
            raise BackupError(f"密钥映射文件第 {line_no} 行不是有效 JSON：{exc}") from exc
        if not isinstance(rec, dict):
            raise BackupError(f"密钥映射文件第 {line_no} 行必须是 JSON 对象。")
        event = rec.get("event")
        if event is not None and event != "roam_key":
            continue
        key_id_raw = rec.get("key_id")
        key_hex = rec.get("key_hex")
        if key_id_raw is None or not isinstance(key_hex, str):
            raise BackupError(f"密钥映射文件第 {line_no} 行缺少 key_id 或 key_hex。")
        try:
            key_id = int(str(key_id_raw), 0)
            key = bytes.fromhex(key_hex)
        except ValueError as exc:
            raise BackupError(f"密钥映射文件第 {line_no} 行字段格式无效：{exc}") from exc
        if len(key) not in VALID_KEY_LENGTHS:
            raise BackupError(f"密钥映射文件第 {line_no} 行（key_id=0x{key_id:x}）密钥长度无效：{len(key)}。")
        prev = key_map.get(key_id)
        if prev is not None and prev != key:
            raise BackupError(f"密钥映射文件中 key_id=0x{key_id:x} 存在冲突密钥。")
        key_map[key_id] = key
    if not key_map:
        raise BackupError(f"密钥映射文件中未找到有效密钥：{path}")
    return key_map


def read_key_id(data: bytes) -> int:
    if len(data) < KEY_ID_OFFSET + KEY_ID_SIZE or data[:4] != b"RMFH":
        raise BackupError("文件头不是有效的 RMFH。")
    return int.from_bytes(data[KEY_ID_OFFSET:KEY_ID_OFFSET + KEY_ID_SIZE], "little")


def select_key(data: bytes, keys: bytes | dict[int, bytes]) -> bytes:
    if isinstance(keys, bytes):
        return keys
    key_id = read_key_id(data)
    key = keys.get(key_id)
    if key is None:
        raise BackupError(f"密钥映射中缺少 key_id=0x{key_id:x}（{key_id}）。")
    return key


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


def find_encrypted(source: Path) -> list[Path]:
    """Return every RMFH container below ``source`` in deterministic order."""
    encrypted = []
    for path in sorted(p for p in source.rglob("*") if p.is_file() and not p.is_symlink()):
        try:
            with path.open("rb") as stream:
                if stream.read(4) == b"RMFH":
                    encrypted.append(path)
        except OSError as exc:
            raise BackupError(f"无法读取文件：{path}（{exc}）") from exc
    if not encrypted:
        raise BackupError("目录中未找到 RMFH 文件。")
    return encrypted


MAX_FAILURE_LOGS = 10


def check_key(source: Path, keys: bytes | dict[int, bytes]) -> tuple[int, list[str]]:
    """Authenticate ``keys`` against every container without writing anything."""
    encrypted = find_encrypted(source)
    if isinstance(keys, dict):
        logger.info("开始校验 %d 个 RMFH 文件（密钥映射含 %d 组 key_id）。", len(encrypted), len(keys))
    else:
        logger.info("开始校验 %d 个 RMFH 文件。", len(encrypted))
    matched = 0
    failures = []
    by_key_id: dict[int, list[int]] = defaultdict(lambda: [0, 0])
    with tqdm(total=len(encrypted), desc="校验密钥", unit="file", dynamic_ncols=True, file=sys.stderr) as progress:
        for path in encrypted:
            relative = path.relative_to(source)
            error: Exception | None = None
            key_id: int | None = None
            try:
                data = path.read_bytes()
                if len(data) >= KEY_ID_OFFSET + KEY_ID_SIZE and data[:4] == b"RMFH":
                    key_id = int.from_bytes(data[KEY_ID_OFFSET:KEY_ID_OFFSET + KEY_ID_SIZE], "little")
                key = select_key(data, keys)
                decrypt_container(data, key)
            except (OSError, BackupError) as exc:
                error = exc
                failures.append(f"{relative}：{exc}")
                if key_id is not None:
                    by_key_id[key_id][1] += 1
            else:
                matched += 1
                if key_id is not None:
                    by_key_id[key_id][0] += 1
            progress.set_postfix(ordered_dict={"ok": matched, "fail": len(failures)}, refresh=False)
            progress.update(1)
            if error is None:
                logger.debug("密钥匹配（key_id=%s）：%s", f"0x{key_id:x}" if key_id is not None else "unknown", relative)
            elif len(failures) <= MAX_FAILURE_LOGS:
                logger.warning("校验失败：%s（%s）", relative, error)
            else:
                if len(failures) == MAX_FAILURE_LOGS + 1:
                    logger.warning("失败文件超过 %d 个，终端不再逐条输出后续失败。", MAX_FAILURE_LOGS)
                logger.debug("校验失败：%s（%s）", relative, error)
    if by_key_id:
        failed_ids = [kid for kid, (_ok, bad) in sorted(by_key_id.items()) if bad > 0]
        if failed_ids:
            detail = ", ".join(f"0x{kid:x}({by_key_id[kid][0]}/{by_key_id[kid][0] + by_key_id[kid][1]})" for kid in failed_ids)
            logger.warning("存在失败的 key_id（共 %d/%d 组）：%s", len(failed_ids), len(by_key_id), detail)
        else:
            logger.info("key_id 汇总：%d 组全部通过。", len(by_key_id))
    return len(encrypted), failures


def decrypt_backup(source: Path, destination: Path, keys: bytes | dict[int, bytes], extract_media: bool) -> tuple[int, int]:
    source = source.expanduser().resolve()
    destination = destination.expanduser().resolve()
    if not source.is_dir():
        raise BackupError(f"备份路径必须是目录：{source}")
    if source == destination or source in destination.parents or destination in source.parents:
        raise BackupError("输出目录不能与备份目录相同，也不能嵌套在备份目录中或反向包含。")
    if destination.exists():
        raise BackupError(f"输出目录已存在，请选择一个新目录：{destination}")
    if not destination.parent.is_dir():
        raise BackupError(f"输出目录的父目录不存在：{destination.parent}")

    encrypted = find_encrypted(source)
    if isinstance(keys, dict):
        missing_ids = set()
        for path in encrypted:
            try:
                with path.open("rb") as stream:
                    hdr = stream.read(KEY_ID_OFFSET + KEY_ID_SIZE)
            except OSError as exc:
                raise BackupError(f"无法读取文件：{path}（{exc}）") from exc
            key_id = read_key_id(hdr)
            if key_id not in keys:
                missing_ids.add(key_id)
        if missing_ids:
            listing = ", ".join(f"0x{k:x}" for k in sorted(missing_ids))
            raise BackupError(f"密钥映射缺少 {len(missing_ids)} 个 key_id：{listing}")

    destination.mkdir()
    succeeded = 0
    extracted = 0
    try:
        for index, path in enumerate(encrypted, 1):
            relative = path.relative_to(source)
            output_relative = output_relative_path(relative)
            target = destination / output_relative
            target.parent.mkdir(parents=True, exist_ok=True)
            try:
                data = path.read_bytes()
                plaintext = decrypt_container(data, select_key(data, keys))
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


def configure_decrypt(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("backup", type=Path, help="单个备份目录（<备份编号> 级目录，纯数字目录名）")
    parser.add_argument("-o", "--output", type=Path, help="新建的解密输出目录（仅 --check-key 可省略；父目录须已存在）")
    key_group = parser.add_mutually_exclusive_group()
    key_group.add_argument("--key-file", type=Path, help="单密钥文件：16/24/32 字节原始密钥或 32/48/64 位十六进制文本；省略时安全提示输入")
    key_group.add_argument("--key-map", type=Path, help="多密钥映射 JSONL 文件（如 probe_key_ids.py 输出），按 RMFH 头的 key_id 自动选密")
    parser.add_argument("--extract-media", action="store_true", help="在保存解密后的 .tar 后，将普通文件安全解包至对应目录")
    parser.add_argument("--check-key", action="store_true", help="只验证密钥能否通过备份中所有 RMFH 文件的 GCM 认证，不创建输出目录、不写入任何文件")
    parser.add_argument("--log-file", type=Path, help="仅配合 --check-key 使用：将全部校验日志（含每个文件的通过/失败明细）写入新建文件，权限 600，父目录须已存在")
    parser.add_argument("--version", action="version", version="%(prog)s " + __version__)
    parser.set_defaults(handler=run_decrypt)


def backup_main() -> int:
    from . import export, hook, key

    parser = argparse.ArgumentParser(prog="wc4-backup", description="离线处理微信备份。")
    parser.add_argument("--version", action="version", version="%(prog)s " + __version__)
    commands = parser.add_subparsers(required=True, dest="command")
    configure_decrypt(commands.add_parser("decrypt", help="使用已有密钥解密备份"))
    key.configure(commands.add_parser("key", help="通过 Frida 从运行中的 Android 微信捕获并验证备份密钥"))
    export.configure(commands.add_parser("export", help="将已解密的聊天包导出为 HTML 和 JSONL"))
    hook.configure(commands.add_parser("hook", help="分析 libaff_biz.so（可从手机拉取热更新库）并生成/注册 Frida hook 偏移"))
    args = parser.parse_args()
    return args.handler(args)


def run_decrypt(args: argparse.Namespace) -> int:
    try:
        log_file = args.log_file.expanduser() if args.log_file is not None else None
        if log_file is not None:
            if not args.check_key:
                raise BackupError("--log-file 仅支持与 --check-key 一起使用。")
            if log_file.exists():
                raise BackupError(f"日志文件已存在，请指定新文件：{log_file}")
            if not log_file.parent.is_dir():
                raise BackupError(f"日志输出目录不存在：{log_file.parent}")
        if not args.check_key and args.output is None:
            raise BackupError("解密必须通过 -o/--output 指定输出目录（仅 --check-key 可省略）。")
        source = require_unit(args.backup, "解密")
        keys: bytes | dict[int, bytes] = load_key_map(args.key_map) if args.key_map is not None else read_key(args.key_file)
        if args.check_key:
            with check_key_logging(log_file):
                total, failures = check_key(source, keys)
                if failures:
                    logger.error("密钥不匹配：%d/%d 个文件未通过 GCM 认证，例如 %s", len(failures), total, failures[0])
                    return 2
                logger.info("密钥有效：%d 个文件全部通过 GCM 认证，未写入任何文件。", total)
                return 0
        output = args.output.expanduser()
        count, extracted = decrypt_backup(source, output, keys, args.extract_media)
    except (BackupError, LayoutError, OSError, UnicodeEncodeError) as exc:
        print(f"错误：{exc}", file=sys.stderr)
        return 2
    print(f"完成：解密 {count} 个文件，输出目录：{output.expanduser().resolve()}")
    if args.extract_media:
        print(f"媒体归档文件已解包：{extracted} 个普通文件。")
    return 0


if __name__ == "__main__":
    raise SystemExit(backup_main())
