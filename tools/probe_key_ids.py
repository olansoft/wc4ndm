#!/usr/bin/env python3
"""Run tools/wechat4_keyid_probe.js and save captured (key_id, key) records to a mode-600 JSONL file."""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import sys
import threading

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

WECHAT_BUNDLE_ID = "com.tencent.mm"
PROBE_SCRIPT = Path(__file__).with_name("wechat4_keyid_probe.js")
HEADER_SIZE = 128
FOOTER_SIZE = 128
NONCE_OFFSET = 19
NONCE_SIZE = 12
TAG_OFFSET = 10
TAG_SIZE = 16
DETACH_TIMEOUT_SECONDS = 1.5


def load_one_sample_per_key_id(backup: Path) -> dict[int, tuple[str, bytes]]:
    """Pick the smallest valid RMFH/RMFT file per uint64 key_id in ``backup``."""
    best: dict[int, tuple[int, str, bytes]] = {}
    for path in sorted(backup.rglob("*")):
        if not path.is_file() or path.is_symlink() or path.name.startswith("._"):
            continue
        size = path.stat().st_size
        if size < HEADER_SIZE + FOOTER_SIZE:
            continue
        with path.open("rb") as stream:
            hdr = stream.read(HEADER_SIZE)
        if hdr[:4] != b"RMFH":
            continue
        key_id = int.from_bytes(hdr[11:19], "little")
        prev = best.get(key_id)
        if prev is not None and size >= prev[0]:
            continue
        data = path.read_bytes()
        if data[-FOOTER_SIZE:-FOOTER_SIZE + 4] != b"RMFT":
            continue
        best[key_id] = (size, str(path.relative_to(backup)), data)
    return {k: (rel, data) for k, (_sz, rel, data) in best.items()}


def verify_sample(sample: bytes, key: bytes) -> bool:
    if len(key) not in (16, 24, 32):
        return False
    nonce = sample[NONCE_OFFSET:NONCE_OFFSET + NONCE_SIZE]
    ct = sample[HEADER_SIZE:-FOOTER_SIZE]
    tag = sample[-FOOTER_SIZE + TAG_OFFSET:-FOOTER_SIZE + TAG_OFFSET + TAG_SIZE]
    try:
        AESGCM(key).decrypt(nonce, ct + tag, None)
    except InvalidTag:
        return False
    return True


def load_existing_keys(
    path: Path,
    samples: dict[int, tuple[str, bytes]],
) -> tuple[set[tuple[int, str]], set[int], bool]:
    """Load valid ``roam_key`` entries from an existing JSONL file."""
    unique_keys: set[tuple[int, str]] = set()
    matched_ids: set[int] = set()
    raw_bytes = path.read_bytes()
    needs_newline = bool(raw_bytes) and not raw_bytes.endswith(b"\n")
    for line_no, line in enumerate(raw_bytes.decode("utf-8").splitlines(), 1):
        line = line.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(f"{path} 第 {line_no} 行不是有效 JSON：{exc}") from exc
        if rec.get("event") != "roam_key":
            continue
        key_hex = rec.get("key_hex")
        key_id_raw = rec.get("key_id")
        if not key_hex or key_id_raw is None:
            continue
        raw = bytes.fromhex(key_hex)
        if len(raw) not in (16, 24, 32):
            continue
        key_id_int = int(str(key_id_raw), 0)
        unique_keys.add((key_id_int, raw.hex()))
        if key_id_int in samples and verify_sample(samples[key_id_int][1], raw):
            matched_ids.add(key_id_int)
    return unique_keys, matched_ids, needs_newline


def format_key_ids(key_ids: set[int]) -> str:
    return ", ".join(f"0x{k:x}" for k in sorted(key_ids))


def detach_with_timeout(session, timeout: float = DETACH_TIMEOUT_SECONDS) -> bool:
    """Detach ``session`` in a daemon thread; return False if Frida hangs."""
    if session is None:
        return True

    def _detach() -> None:
        try:
            session.detach()
        except Exception:
            pass

    worker = threading.Thread(target=_detach, daemon=True)
    worker.start()
    try:
        worker.join(timeout)
    except KeyboardInterrupt:
        return False
    return not worker.is_alive()


def main() -> int:
    parser = argparse.ArgumentParser(description="捕获并记录 RoamKeyManager 的 (key_id, key) 映射。")
    parser.add_argument("-o", "--output", type=Path, required=True, help="JSONL 日志文件（权限 600，父目录须已存在）")
    parser.add_argument("--append", action="store_true", help="合并追加到已有 JSONL 文件（若不存在则新建），并跳过已记录的 (key_id, key)")
    parser.add_argument("--pid", type=int, help="小而美主进程 PID；多开/分身环境下建议显式指定")
    parser.add_argument("--backup", type=Path, help="可选：单个 <备份编号> 级目录，用于校验 key_id 并在抓齐全部后自动退出")
    parser.add_argument(
        "--mode",
        choices=("after-call", "evp", "roam-onleave"),
        default="after-call",
        help="Hook 模式：after-call（默认，仅 onEnter，避开 onLeave 跳板）、evp（仅 EVP_*）、roam-onleave（旧模式）",
    )
    parser.add_argument("--no-evp", action="store_true", help="在非 evp 模式下关闭 EVP_* 交叉校验钩子")
    parser.add_argument("--runtime", choices=("qjs", "v8"), default="qjs", help="Frida JS 运行时（默认 qjs，可切 v8 对比崩溃）")
    args = parser.parse_args()

    output = args.output.expanduser()
    if not output.parent.is_dir():
        print(f"错误：输出目录不存在：{output.parent}", file=sys.stderr)
        return 2
    if output.exists():
        if not args.append:
            print(f"错误：输出文件已存在：{output}（如需合并请加 --append）", file=sys.stderr)
            return 2
        if not output.is_file():
            print(f"错误：输出路径不是普通文件：{output}", file=sys.stderr)
            return 2

    samples: dict[int, tuple[str, bytes]] = {}
    if args.backup is not None:
        backup = args.backup.expanduser().resolve()
        if not backup.is_dir() or not backup.name.isdigit():
            print(f"错误：--backup 只接受纯数字 <备份编号> 级目录：{backup}", file=sys.stderr)
            return 2
        samples = load_one_sample_per_key_id(backup)
        print(f"已加载 {len(samples)} 个 key_id 校验样本。", flush=True)

    target_ids = set(samples.keys())
    unique_keys: set[tuple[int, str]] = set()
    matched_ids: set[int] = set()
    needs_newline = False
    if args.append and output.exists():
        try:
            unique_keys, matched_ids, needs_newline = load_existing_keys(output, samples)
        except (OSError, UnicodeDecodeError, ValueError) as exc:
            print(f"错误：无法读取已有日志文件：{exc}", file=sys.stderr)
            return 2
        if target_ids:
            missing = target_ids - matched_ids
            print(
                f"已从 {output} 载入 {len(unique_keys)} 组已有密钥"
                f"（覆盖 {len(matched_ids)}/{len(target_ids)} 个 key_id"
                + (f"，仍缺 {len(missing)} 个：{format_key_ids(missing)}" if missing else "")
                + "）。",
                flush=True,
            )
            if not missing:
                print(f"已覆盖 --backup 中全部 {len(target_ids)}/{len(target_ids)} 个 key_id，无需继续捕获。", flush=True)
                return 0
        else:
            print(f"已从 {output} 载入 {len(unique_keys)} 组已有密钥。", flush=True)

    try:
        import frida
    except ImportError:
        print("错误：未安装 Frida；请使用 `uv run --extra key python tools/probe_key_ids.py ...` 运行。", file=sys.stderr)
        return 2

    flags = os.O_WRONLY | os.O_CREAT | (os.O_APPEND if args.append else os.O_EXCL)
    fd = os.open(output, flags, 0o600)
    log_stream = os.fdopen(fd, "a" if args.append else "w", encoding="utf-8", newline="\n")
    if needs_newline:
        log_stream.write("\n")
        log_stream.flush()

    done = threading.Event()
    lock = threading.Lock()
    state = {"completed": False, "force_exit": False}

    def write_record(record: dict) -> None:
        record.setdefault("ts", datetime.now(timezone.utc).isoformat(timespec="milliseconds"))
        with lock:
            if log_stream.closed:
                return
            log_stream.write(json.dumps(record, ensure_ascii=False) + "\n")
            log_stream.flush()

    def on_message(message, data):
        if done.is_set():
            return
        if message.get("type") == "error":
            desc = message.get("description", "Frida script error")
            print(f"[SCRIPT ERROR] {desc}", file=sys.stderr, flush=True)
            write_record({"event": "script_error", "detail": desc})
            done.set()
            return

        payload = message.get("payload") or {}
        event = payload.get("event")
        if event == "ready":
            print(
                f"已就绪：{payload.get('build')} | mode={payload.get('mode')} include_evp={payload.get('include_evp')} "
                f"| {payload.get('aff_path')} @ {payload.get('aff_base')}",
                flush=True,
            )
            if target_ids:
                print(
                    f"请在手机上执行恢复或备份操作；抓齐全部 {len(target_ids)} 个 key_id 后将自动退出，也可按 Ctrl+C 结束。",
                    flush=True,
                )
            else:
                print("请在手机上执行恢复或备份操作，按 Ctrl+C 结束。", flush=True)
            write_record(payload)
        elif event == "roam_key" and data is not None:
            raw = bytes(data)
            key_id_str = str(payload.get("key_id"))
            key_id_int = int(key_id_str, 0)
            key_hex = raw.hex()
            pair = (key_id_int, key_hex)
            digest = hashlib.sha256(raw).hexdigest()[:12]
            verified = None
            sample_rel = None
            if key_id_int in samples:
                sample_rel, sample_bytes = samples[key_id_int]
                verified = verify_sample(sample_bytes, raw)
                if verified:
                    matched_ids.add(key_id_int)
            with lock:
                already_have = pair in unique_keys
                if not already_have and len(raw) in (16, 24, 32):
                    unique_keys.add(pair)
            status = "MATCH" if verified is True else ("FAIL" if verified is False else "NO_SAMPLE")
            progress = f" [进度 {len(matched_ids)}/{len(target_ids)}]" if target_ids and verified is True else ""
            dup_tag = " [已存在]" if already_have else ""
            print(
                f"[{payload.get('source')}] key_id=0x{key_id_int:x} ({key_id_int}) "
                f"len={len(raw)} sha256={digest} verify={status}{progress}{dup_tag} caller={payload.get('caller')}",
                flush=True,
            )
            if not already_have:
                write_record({
                    **payload,
                    "key_id": str(key_id_int),
                    "key_id_hex": f"0x{key_id_int:x}",
                    "key_hex": key_hex,
                    "key_sha256_12": digest,
                    "verified": verified,
                    "sample": sample_rel,
                })
            if target_ids and matched_ids >= target_ids:
                print(
                    f"\n已抓齐并校验 --backup 中全部 {len(target_ids)}/{len(target_ids)} 个 key_id，"
                    f"共记录 {len(unique_keys)} 组唯一 (key_id, key)，输出：{output}",
                    flush=True,
                )
                write_record({
                    "event": "all_matched",
                    "matched": len(matched_ids),
                    "total": len(target_ids),
                })
                state["completed"] = True
                done.set()
        elif event == "evp_key" and data is not None:
            raw = bytes(data)
            digest = hashlib.sha256(raw).hexdigest()[:12]
            print(
                f"[EVP_{payload.get('kind')}] len={len(raw)} sha256={digest} "
                f"iv={payload.get('iv_hex')} caller={payload.get('caller')}",
                flush=True,
            )
            write_record({
                **payload,
                "key_hex": raw.hex(),
                "key_sha256_12": digest,
            })
        else:
            print(f"[{event}] {payload}", flush=True)
            write_record(payload)

    session = None
    try:
        device = frida.get_usb_device(timeout=10)
        pid = args.pid
        if pid is None:
            app = next((a for a in device.enumerate_applications() if a.identifier == WECHAT_BUNDLE_ID), None)
            if app is None or not app.pid:
                print("错误：未找到运行中的小而美主进程；请启动小而美或指定 --pid。", file=sys.stderr)
                return 2
            pid = app.pid
        session = device.attach(pid)

        def on_detached(reason, crash):
            if not done.is_set():
                print(f"进程已断开：{reason}", file=sys.stderr, flush=True)
                write_record({"event": "detached", "reason": reason})
                done.set()

        session.on("detached", on_detached)
        cfg = json.dumps({"mode": args.mode, "includeEvp": not args.no_evp})
        source = f"globalThis.__PROBE_CONFIG__ = {cfg};\n" + PROBE_SCRIPT.read_text(encoding="utf-8")
        script = session.create_script(source, runtime=args.runtime)
        script.on("message", on_message)
        script.load()
        # Use a short wait timeout so Ctrl+C is always delivered promptly on POSIX.
        while not done.wait(timeout=0.5):
            pass
    except KeyboardInterrupt:
        done.set()
        print(f"\n已停止；共记录 {len(unique_keys)} 组唯一 (key_id, key)，输出：{output}", flush=True)
        if target_ids:
            missing = target_ids - matched_ids
            if missing:
                print(f"仍缺 {len(missing)}/{len(target_ids)} 个 key_id：{format_key_ids(missing)}", flush=True)
    finally:
        with lock:
            if not log_stream.closed:
                log_stream.flush()
                log_stream.close()
        if session is not None and not detach_with_timeout(session):
            # Frida native threads can hang inside detach() or block interpreter shutdown.
            state["force_exit"] = True
    if state["force_exit"]:
        sys.stdout.flush()
        sys.stderr.flush()
        os._exit(0)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
