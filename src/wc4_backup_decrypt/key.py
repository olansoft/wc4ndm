"""Capture candidate backup keys from a running Android WeChat process via Frida."""
from __future__ import annotations

import argparse
import os
import sys
import threading
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .layout import LayoutError, require_unit

WECHAT_BUNDLE_ID = "com.tencent.mm"
HOOK_SCRIPT = Path(__file__).with_name("wechat4_key_hook.js")
HEADER_SIZE = 128
FOOTER_SIZE = 128
NONCE_OFFSET = 19
NONCE_SIZE = 12
TAG_OFFSET = 10
TAG_SIZE = 16


class CaptureError(Exception):
    """A key capture failure reported to the user."""


def load_samples(backup: Path) -> list[bytes]:
    """Return RMFH/RMFT containers from ``backup``, smallest first."""
    samples = []
    for path in sorted(backup.rglob("*")):
        if not path.is_file() or path.is_symlink():
            continue
        try:
            with path.open("rb") as stream:
                if stream.read(4) != b"RMFH":
                    continue
            data = path.read_bytes()
        except OSError as exc:
            raise CaptureError(f"无法读取备份文件：{path}（{exc}）") from exc
        if len(data) >= HEADER_SIZE + FOOTER_SIZE and data[-FOOTER_SIZE:-FOOTER_SIZE + 4] == b"RMFT":
            samples.append(data)
    samples.sort(key=len)
    return samples


def authenticate(sample: bytes, key: bytes) -> bool:
    """Check ``key`` against one container's AES-128-GCM tag without decrypting output."""
    nonce = sample[NONCE_OFFSET:NONCE_OFFSET + NONCE_SIZE]
    ciphertext = sample[HEADER_SIZE:-FOOTER_SIZE]
    tag = sample[-FOOTER_SIZE + TAG_OFFSET:-FOOTER_SIZE + TAG_OFFSET + TAG_SIZE]
    try:
        AESGCM(key).decrypt(nonce, ciphertext + tag, None)
    except InvalidTag:
        return False
    return True


def write_key(output: Path, key: bytes) -> None:
    try:
        fd = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(key)
    except OSError as exc:
        raise CaptureError(f"保存密钥失败：{output}（{exc}）") from exc


def capture(backup: Path, output: Path, pid: int | None) -> bool:
    """Attach to WeChat, verify candidates in memory, and save the first valid key."""
    output = output.expanduser()
    if output.exists():
        raise CaptureError("密钥输出文件已存在。")
    if not output.parent.is_dir():
        raise CaptureError(f"密钥输出目录不存在：{output.parent}")
    try:
        backup = require_unit(backup, "密钥捕获")
    except LayoutError as exc:
        raise CaptureError(str(exc)) from exc
    samples = load_samples(backup)
    if not samples:
        raise CaptureError("未找到有效的 RMFH/RMFT 备份文件。")

    try:
        import frida
    except ImportError as exc:  # pragma: no cover - depends on optional dependency
        raise CaptureError("未安装 Frida；请使用 `uv run --extra key wc4-backup key ...` 运行。") from exc

    print(f"已加载 {len(samples)} 个备份文件，候选密钥只在内存中验证。", flush=True)
    done = threading.Event()
    seen: set[bytes] = set()
    state = {"verified": False, "error": None}

    def on_message(message, data):
        if message.get("type") == "error":
            state["error"] = message.get("description", "Frida 脚本错误")
            done.set()
            return
        payload = message.get("payload") or {}
        event = payload.get("event")
        if event == "ready":
            print(f"观察器已就绪（小而美 {payload.get('build', '未知版本')}），请在手机上开始备份。", flush=True)
        elif event == "read_error":
            print("读取候选参数失败：" + payload.get("detail", ""), flush=True)
        elif event == "candidate" and data is not None:
            key = bytes(data)
            if len(key) != 16 or key in seen:
                return
            seen.add(key)
            print(f"正在验证候选密钥 {len(seen)}，调用位置 {payload.get('caller', 'unknown')}。", flush=True)
            if not any(authenticate(sample, key) for sample in samples):
                return
            try:
                write_key(output, key)
            except CaptureError as exc:
                state["error"] = str(exc)
            else:
                state["verified"] = True
                print(f"密钥已通过 GCM 认证并保存至 {output}。", flush=True)
            done.set()

    try:
        device = frida.get_usb_device(timeout=10)
        if pid is None:
            application = next((a for a in device.enumerate_applications() if a.identifier == WECHAT_BUNDLE_ID), None)
            if application is None or not application.pid:
                raise CaptureError("未找到运行中的小而美主进程；请启动小而美或使用 --pid 指定进程。")
            pid = application.pid
        session = device.attach(pid)
    except Exception as exc:
        raise CaptureError(f"无法连接设备或进程：{exc}") from exc

    def on_detached(reason, crash):
        if not done.is_set():
            state["error"] = f"小而美进程已断开：{reason}"
            done.set()

    session.on("detached", on_detached)
    try:
        script = session.create_script(HOOK_SCRIPT.read_text(encoding="utf-8"))
        script.on("message", on_message)
        script.load()
        done.wait()
    except KeyboardInterrupt:
        print("已停止观察。", flush=True)
    finally:
        session.detach()
    if state["error"]:
        raise CaptureError(state["error"])
    return state["verified"]


def configure(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("backup", type=Path, help="单个备份目录（<备份编号> 级目录，纯数字目录名），用其中的 RMFH 文件验证候选密钥")
    parser.add_argument("--output", "-o", type=Path, required=True, help="保存已验证密钥的新文件（16 字节原始密钥，权限 600；父目录须已存在）")
    parser.add_argument("--pid", type=int, help="小而美主进程 PID；默认自动查找")
    parser.set_defaults(handler=run)


def run(args: argparse.Namespace) -> int:
    try:
        verified = capture(args.backup, args.output, args.pid)
    except (CaptureError, LayoutError) as exc:
        print(f"错误：{exc}", file=sys.stderr)
        return 2
    return 0 if verified else 1
