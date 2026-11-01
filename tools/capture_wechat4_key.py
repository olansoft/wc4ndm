#!/usr/bin/env python3
"""Capture candidate keys on an authorized device and authenticate them locally."""
import argparse
import os
from pathlib import Path
import threading

import frida
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def main():
    parser = argparse.ArgumentParser(description='从已启动的微信获取并验证备份密钥。')
    parser.add_argument('backup', type=Path, help='包含 RMFH 文件的本地备份目录')
    parser.add_argument('--output', type=Path, required=True, help='保存已验证密钥的新文件')
    parser.add_argument('--pid', type=int, help='微信主进程 PID；默认自动查找')
    args = parser.parse_args()
    if args.output.exists():
        parser.error('密钥输出文件已存在。')
    if not args.backup.is_dir():
        parser.error('备份路径必须是目录。')
    samples = []
    for path in args.backup.rglob('*'):
        if not path.is_file() or path.is_symlink():
            continue
        with path.open('rb') as stream:
            if stream.read(4) != b'RMFH':
                continue
        data = path.read_bytes()
        if len(data) >= 256 and data[-128:-124] == b'RMFT':
            samples.append(data)
    if not samples:
        parser.error('未找到有效的 RMFH/RMFT 备份文件。')
    samples.sort(key=len)
    print(f'已加载 {len(samples)} 个备份文件，候选密钥只在内存中验证。', flush=True)
    done = threading.Event()
    seen = set()
    result = {'verified': False, 'error': None}

    def on_message(message, data):
        if message.get('type') == 'error':
            result['error'] = message.get('description', 'Frida 脚本错误')
            done.set()
            return
        payload = message.get('payload', {})
        event = payload.get('event')
        if event == 'ready':
            print('观察器已就绪，请在手机上开始备份。', flush=True)
        elif event == 'read_error':
            print('读取候选参数失败：' + payload.get('detail', ''), flush=True)
        elif event == 'candidate' and data is not None:
            key = bytes(data)
            if len(key) != 16 or key in seen:
                return
            seen.add(key)
            print(f"正在验证候选密钥 {len(seen)}，调用位置 {payload.get('caller', 'unknown')}。", flush=True)
            for sample in samples:
                try:
                    AESGCM(key).decrypt(sample[19:31], sample[128:-128] + sample[-118:-102], None)
                except InvalidTag:
                    continue
                try:
                    fd = os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                    with os.fdopen(fd, 'wb') as stream:
                        stream.write(key)
                except OSError as exc:
                    result['error'] = f'保存密钥失败：{exc}'
                else:
                    result['verified'] = True
                    print(f'密钥已通过 GCM 认证并保存至 {args.output}。', flush=True)
                done.set()
                return

    device = frida.get_usb_device(timeout=10)
    if args.pid is not None:
        pid = args.pid
    else:
        application = next((app for app in device.enumerate_applications() if app.identifier == 'com.tencent.mm'), None)
        if application is None or not application.pid:
            raise SystemExit('未找到运行中的微信主进程；请启动微信或使用 --pid 指定进程。')
        pid = application.pid
    session = device.attach(pid)
    script = session.create_script(Path(__file__).with_name('wechat4_key_hook.js').read_text())
    script.on('message', on_message)
    def on_detached(reason, crash):
        if not done.is_set():
            result['error'] = f'微信进程已断开：{reason}'
            done.set()

    session.on('detached', on_detached)
    try:
        script.load()
        done.wait()
    except KeyboardInterrupt:
        print('已停止观察。', flush=True)
    finally:
        session.detach()
    if result['error']:
        raise SystemExit(result['error'])
    return 0 if result['verified'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
