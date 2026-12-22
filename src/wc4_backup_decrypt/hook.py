"""Derive hook offsets for a libaff_biz.so build and register it in the Frida hook.

The hook needs, per build, the image-relative GOT slot of ``EVP_aes_128_gcm``,
``EVP_EncryptInit_ex`` and ``EVP_DecryptInit_ex`` plus one PLT stub used as a
build signature. Everything comes from the ELF dynamic segment (``DT_JMPREL``
relocations and ``.dynsym``) and a decode of the ``adrp/ldr/add/br`` PLT stubs,
so no disassembler or AI analysis is required for a new WeChat build.

Workflow for a phone with a hot-patched (Tinker) WeChat::

    uv run wc4-backup hook --from-device --write        # pull loaded lib, analyse, register
    uv run --extra key wc4-backup key <backup> -o key   # hook now recognises the build
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

HOOK_SCRIPT = Path(__file__).with_name("wechat4_key_hook.js")
PACKAGE = "com.tencent.mm"
TARGET_DIR = "samples"
FUNCTIONS = {"cipher128": "EVP_aes_128_gcm", "encrypt": "EVP_EncryptInit_ex", "decrypt": "EVP_DecryptInit_ex"}
R_AARCH64_JUMP_SLOT = 1026
BR_X17 = 0xD61F0220


class HookBuildError(Exception):
    """The library could not be pulled, parsed, or does not look like libaff_biz.so."""


# --- ELF parsing ---------------------------------------------------------------------------

def _u16(b, o): return int.from_bytes(b[o:o + 2], "little")
def _u32(b, o): return int.from_bytes(b[o:o + 4], "little")
def _u64(b, o): return int.from_bytes(b[o:o + 8], "little")


class Elf:
    """Minimal ELF64 little-endian reader: segments, dynamic tags, vaddr->offset."""

    def __init__(self, data: bytes):
        self.data = data
        if data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1 or _u16(data, 18) != 183:
            raise HookBuildError("不是 ELF64 小端 AArch64 文件。")
        phoff, phentsize, phnum = _u64(data, 0x20), _u16(data, 0x36), _u16(data, 0x38)
        self.loads = []
        self.dynamic = None
        for i in range(phnum):
            p_type, p_flags, p_offset, p_vaddr, _pa, p_filesz, _memsz, _align = struct_iter(data, phoff + i * phentsize)
            if p_type == 1:
                self.loads.append((p_flags, p_offset, p_vaddr, p_filesz))
            elif p_type == 2:
                self.dynamic = (p_offset, p_vaddr, p_filesz)
        if self.dynamic is None:
            raise HookBuildError("缺少 PT_DYNAMIC 段。")
        self.tags: dict[int, list[int]] = {}
        off, _va, size = self.dynamic
        for o in range(off, off + size, 16):
            tag, val = _u64(data, o), _u64(data, o + 8)
            if tag == 0:
                break
            self.tags.setdefault(tag, []).append(val)

    def offset(self, vaddr: int) -> int:
        for _flags, offset, va, filesz in self.loads:
            if va <= vaddr < va + filesz:
                return offset + (vaddr - va)
        raise HookBuildError(f"虚拟地址 0x{vaddr:x} 未映射到文件。")

    def read(self, vaddr: int, size: int) -> bytes:
        o = self.offset(vaddr)
        return self.data[o:o + size]

    def exec_segments(self):
        return [(va, filesz) for flags, _o, va, filesz in self.loads if flags & 1]


def struct_iter(data: bytes, o: int):
    return (_u32(data, o), _u32(data, o + 4), _u64(data, o + 8), _u64(data, o + 16),
            _u64(data, o + 24), _u64(data, o + 32), _u64(data, o + 40), _u64(data, o + 48))


def symbol_name(elf: Elf, symtab: int, strtab: int, index: int) -> str:
    sym = elf.read(symtab + index * 24, 24)
    name_off = _u32(sym, 0)
    start = elf.offset(strtab + name_off)
    end = elf.data.index(b"\0", start)
    return elf.data[start:end].decode("ascii", errors="replace")


def plt_stubs(elf: Elf, slot: int) -> list[int]:
    """Return vaddrs of 16-byte ``adrp x16; ldr x17,[x16,#imm]; add x16,x16,#imm; br x17`` stubs targeting ``slot``."""
    found = []
    for va, size in elf.exec_segments():
        seg = elf.data[elf.offset(va):elf.offset(va) + size]
        for i in range(0, len(seg) - 16, 4):
            w0, w1, w2, w3 = (_u32(seg, i), _u32(seg, i + 4), _u32(seg, i + 8), _u32(seg, i + 12))
            # adrp x16, imm: op=1 (bit31), immlo bits 30-29, 10000 at bits 28-24, immhi bits 23-5, Rd=16
            # adrp x16: op=1 (bit 31), 10000 (bits 28-24), Rd=16; immlo/immhi are free.
            if (w0 & 0x9F00001F) != 0x90000010 or w3 != BR_X17:
                continue
            immlo, immhi = (w0 >> 29) & 3, (w0 >> 5) & 0x7FFFF
            page = ((va + i) & ~0xFFF) + (((immhi << 2) | immlo) << 12)
            # ldr x17, [x16, #imm12]  ; add x16, x16, #imm12
            if w1 & 0xFFC003FF != 0xF9400211 or w2 & 0xFFC003FF != 0x91000210:
                continue
            imm_ldr, imm_add = ((w1 >> 10) & 0xFFF) * 8, (w2 >> 10) & 0xFFF  # ldr imm12 is scaled by 8
            if imm_ldr == imm_add and page + imm_ldr == slot:
                found.append(va + i)
    return found


def analyse(data: bytes) -> dict:
    """Return the hook build entry for a libaff_biz.so image."""
    elf = Elf(data)
    for tag in (23, 2, 5, 6):  # DT_JMPREL, DT_PLTRELSZ, DT_STRTAB, DT_SYMTAB
        if tag not in elf.tags:
            raise HookBuildError(f"动态段缺少 tag {tag}，不是标准 PLT 布局。")
    jmprel, relsz, strtab, symtab = elf.tags[23][0], elf.tags[2][0], elf.tags[5][0], elf.tags[6][0]
    got: dict[str, int] = {}
    for o in range(elf.offset(jmprel), elf.offset(jmprel) + relsz, 24):
        r_offset, r_info, _addend = _u64(data, o), _u64(data, o + 8), _u64(data, o + 16)
        if r_info & 0xFFFFFFFF != R_AARCH64_JUMP_SLOT:
            continue
        name = symbol_name(elf, symtab, strtab, r_info >> 32)
        for key, wanted in FUNCTIONS.items():
            if name == wanted and key not in got:
                got[key] = r_offset
    missing = [FUNCTIONS[k] for k in FUNCTIONS if k not in got]
    if missing:
        raise HookBuildError("未在 .rela.plt 中找到导入：" + "、".join(missing))
    stubs = plt_stubs(elf, got["cipher128"])
    if not stubs:
        raise HookBuildError("未找到指向 EVP_aes_128_gcm GOT 槽的 PLT 桩指令序列。")
    stub = stubs[0]
    entry = {
        "version": None,
        "sha256": hashlib.sha256(data).hexdigest(),
        "plt": stub,
        "pltBytes": list(elf.read(stub, 16)),
        "got": got,
        "stubs": {k: plt_stubs(elf, v) for k, v in got.items()},
    }
    return entry


# --- device pull ----------------------------------------------------------------------------

def adb(*args: str, check: bool = True) -> str:
    cmd = ["adb", *args]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if check and proc.returncode != 0:
        raise HookBuildError(f"{' '.join(cmd)} 失败：{proc.stderr.strip() or proc.stdout.strip()}")
    return proc.stdout


def loaded_library_path(serial: str | None, pid: int | None = None) -> str:
    base = ["-s", serial] if serial else []
    pids = [str(pid)] if pid is not None else adb(*base, "shell", "pidof", PACKAGE, check=False).split()
    if not pids:
        raise HookBuildError("设备上未找到运行中的小而美进程；请先启动小而美。")
    for candidate_pid in pids:
        maps = adb(*base, "shell", "su", "-c", f"cat /proc/{candidate_pid}/maps", check=False)
        m = re.search(r"(/\S*/libaff_biz\.so)", maps)
        if m:
            return m.group(1)
    if pid is not None:
        raise HookBuildError(f"无法从指定进程 {pid} 找到已加载的 libaff_biz.so；请确认 PID、进程状态及 root（su）权限。")
    raise HookBuildError("无法读取进程映射；请确认 root（su）可用。")


def pull_library(path: str, serial: str | None, destination: Path) -> Path:
    base = ["-s", serial] if serial else []
    proc = subprocess.run(["adb", *base, "exec-out", "su", "-c", f"cat {path}"], capture_output=True)
    if proc.returncode != 0 or proc.stdout[:4] != b"\x7fELF":
        raise HookBuildError("拉取失败：su 不可用或路径不可读。")
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_bytes(proc.stdout)
    return destination


def positive_pid(value: str) -> int:
    try:
        pid = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("PID 必须是正整数。") from exc
    if pid <= 0:
        raise argparse.ArgumentTypeError("PID 必须是正整数。")
    return pid


# --- hook registration ------------------------------------------------------------------------

def registered_sha256() -> set[str]:
    return set(re.findall(r"sha256[\"']?\s*[:=]\s*[\"']([0-9a-f]{64})", HOOK_SCRIPT.read_text(encoding="utf-8")))


def write_entry(entry: dict) -> None:
    text = HOOK_SCRIPT.read_text(encoding="utf-8")
    if entry["sha256"] in registered_sha256():
        return
    got = ", ".join(f"{k}: 0x{entry['got'][k]:x}" for k in FUNCTIONS)
    stubs = entry["stubs"]
    block = (
        f"  {{\n"
        f"    version: {json.dumps(entry['version'], ensure_ascii=False)}, sha256: '{entry['sha256']}',\n"
        f"    // PLT stubs: aes@0x{stubs['cipher128'][0]:x} enc@0x{stubs['encrypt'][0]:x} dec@0x{stubs['decrypt'][0]:x}\n"
        f"    plt: 0x{entry['plt']:x},\n"
        f"    pltBytes: [{', '.join('0x%02x' % b for b in entry['pltBytes'])}],\n"
        f"    got: {{ {got} }},\n"
        f"  }},\n"
    )
    marker = "];\n"
    idx = text.index(marker, text.index("const BUILDS"))
    HOOK_SCRIPT.write_text(text[:idx] + block + text[idx:], encoding="utf-8")


def configure(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("library", type=Path, nargs="?", help="本地 libaff_biz.so 文件；省略时需 --from-device")
    parser.add_argument("--from-device", action="store_true", help="通过 adb（root）拉取手机上小而美实际加载的 libaff_biz.so")
    parser.add_argument("--serial", help="adb 设备序列号；仅连接一台设备时可省略")
    parser.add_argument("--pid", type=positive_pid, help="指定目标进程 PID；默认自动查找小而美进程")
    parser.add_argument("--version", help="写入 hook 时显示的版本标签，例如 '8.0.82 (tinker xxxx)'")
    parser.add_argument("--write", action="store_true", help=f"把该构建追加到 {HOOK_SCRIPT.name} 的 BUILDS 表（已存在则跳过）")
    parser.add_argument("--json", action="store_true", help="以 JSON 输出分析结果")
    parser.set_defaults(handler=run)


def run(args: argparse.Namespace) -> int:
    try:
        if args.pid is not None and (not args.from_device or args.library is not None):
            raise HookBuildError("--pid 仅支持与 --from-device 一起使用，且不能同时指定本地库文件。")
        if args.library is None and not args.from_device:
            raise HookBuildError("请指定本地库文件或使用 --from-device。")
        if args.library is None:
            path = loaded_library_path(args.serial, args.pid)
            name = re.sub(r"[^A-Za-z0-9._-]", "_", path.split("/tinker/", 1)[1].split("/", 1)[0]) if "/tinker/" in path else "apk"
            args.library = pull_library(path, args.serial, Path(TARGET_DIR) / f"libaff_biz_{name}.so")
            print(f"已拉取 {path} -> {args.library}")
        entry = analyse(args.library.read_bytes())
        entry["version"] = args.version or f"{args.library.stem}"
        known = registered_sha256()
        entry["registered"] = entry["sha256"] in known
        if args.json:
            print(json.dumps(entry, indent=2))
        else:
            print(f"SHA-256 : {entry['sha256']}" + ("  (已在 hook 中)" if entry["registered"] else ""))
            for key, func in FUNCTIONS.items():
                print(f"{func:<22} GOT 0x{entry['got'][key]:<10x} PLT " + ", ".join(f"0x{s:x}" for s in entry["stubs"][key]))
            print(f"签名桩  : 0x{entry['plt']:x}  " + " ".join(f"{b:02x}" for b in entry["pltBytes"]))
        if args.write:
            write_entry(entry)
            print(f"已写入 {HOOK_SCRIPT.name}" if not entry["registered"] else "hook 已包含该构建，未重复写入")
    except HookBuildError as exc:
        print(f"错误：{exc}", file=sys.stderr)
        return 2
    return 0
