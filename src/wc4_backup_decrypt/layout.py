"""Helpers for validating a single backup unit directory.

Desktop client layout::

    xwechat_backup/<wxid>/<device hash>/files/<N>/      <- one backup unit
        pkg.attr, pkg_info.dat, backup_time.dat, ...
        <account hash>/ChatPackage/..., Index/..., Media/...

``<N>`` is a numeric backup id. Every subcommand takes one unit directory directly.
"""
from __future__ import annotations

from pathlib import Path

UNIT_LAYOUT = "xwechat_backup/<wxid>/<设备哈希>/files/<备份编号>"


class LayoutError(ValueError):
    """The given path is not a backup unit directory."""


def is_unit(path: Path) -> bool:
    return path.is_dir() and path.name.isdigit()


def require_unit(path: Path, action: str) -> Path:
    """Return ``path`` only if it is a single numeric backup unit directory."""
    resolved = path.expanduser().resolve()
    if not resolved.is_dir():
        raise LayoutError(f"路径不是目录：{resolved}")
    if not is_unit(resolved):
        raise LayoutError(f"{action}只接受 <备份编号> 级目录（纯数字目录名），当前为：{resolved}")
    return resolved
