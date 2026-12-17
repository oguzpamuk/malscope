"""``lnk`` analyzer: stdlib MS-SHLLINK parser (ADR-22, LNK-001..008).

Header, LinkTargetIDList (shell items -> best-effort path), LinkInfo
(VolumeID, LocalBasePath, CommonNetworkRelativeLink), StringData,
ExtraData blocks (Environment, IconEnvironment, Tracker, KnownFolder ...)
and the terminal block. ``structure_size`` is the offset right after the
terminal block, so ``size - structure_size`` is appended data (LNK-005).
"""

from __future__ import annotations

import datetime as _dt
import struct
from dataclasses import dataclass, field

from malscope.analyzers._common import Buf, decode, parse_guard, utf16z
from malscope.analyzers._register import register
from malscope.analyzers.base import AnalyzerInput, AnalyzerSpec
from malscope.core.errors import ParseFailed
from malscope.core.filetypes import FileType
from malscope.core.modelkeys import LNK
from malscope.core.parsed import LnkModel

__all__ = ["LNK_CLSID", "analyze_lnk", "parse_lnk"]

LNK_CLSID = bytes.fromhex("0114020000000000c000000000000046")
_MAX_STRING = 65535
_MAX_BLOCKS = 64
_EPOCH = _dt.datetime(1601, 1, 1, tzinfo=_dt.UTC)


def _filetime(value: int) -> str | None:
    if not value or value > 0x7FFFFFFFFFFFFFFF:
        return None
    try:
        return (_EPOCH + _dt.timedelta(microseconds=value // 10)).isoformat().replace("+00:00", "Z")
    except OverflowError:
        return None


@dataclass
class _Lnk:
    flags: int = 0
    show: int = 1
    icon_index: int = 0
    times: list[tuple[str, str]] = field(default_factory=list)
    idlist_path: str | None = None
    local_base: str | None = None
    suffix: str | None = None
    net_name: str | None = None
    device: str | None = None
    drive_type: int | None = None
    serial: str | None = None
    strings: dict[str, str] = field(default_factory=dict)
    env: str | None = None
    icon_env: str | None = None
    machine: str | None = None
    mac: str | None = None
    end: int = 0
    blocks: list[int] = field(default_factory=list)


def _item_name(item: bytes) -> str | None:
    kind = item[0] & 0x70 if item else 0
    if item[:1] in (b"\x2f", b"\x23", b"\x25", b"\x29"):
        return decode(item[1:].split(b"\x00")[0], "latin-1") or None
    if kind == 0x30 and len(item) > 12:
        short_end = item.find(b"\x00", 12)
        short = decode(item[12:short_end], "cp1252") if short_end > 12 else None
        ext_at = item.find(b"\x04\x00\xef\xbe")
        if ext_at >= 4:
            version = struct.unpack_from("<H", item, ext_at - 2)[0]
            off = 46 if version >= 9 else 42 if version == 8 else 38 if version == 7 else 18
            name = utf16z(item[ext_at - 4 + off : ext_at - 4 + off + 1024])
            if name and all(c.isprintable() for c in name):
                return name
        return short
    return None


def _idlist(buf: Buf, pos: int, lnk: _Lnk) -> int:
    size = buf.u16(pos)
    end = pos + 2 + size
    p = pos + 2
    parts: list[str] = []
    while p + 2 <= min(end, buf.size) and len(parts) < 64:
        isz = buf.u16(p)
        if isz < 2:
            break
        name = _item_name(buf.clamped(p + 2, isz - 2))
        if name:
            parts.append(name.rstrip("\\"))
        p += isz
    if parts:
        lnk.idlist_path = "\\".join(parts)
    return end


def _cstr(buf: Buf, base: int, off: int, unicode: bool = False) -> str | None:
    if not off:
        return None
    if unicode:
        return utf16z(buf.clamped(base + off, 2 * 4096)) or None
    return decode(buf.cstr(base + off, 4096), "cp1252") or None


def _link_info(buf: Buf, pos: int, lnk: _Lnk) -> int:
    total, hsize, flags, vol, base, cnrl, suffix = buf.unpack("<IIIIIII", pos)
    if total < 0x1C or hsize < 0x1C:
        raise ParseFailed("lnk", "bad LinkInfo")
    uni_base = buf.u32(pos + 0x1C) if hsize >= 0x24 else 0
    if flags & 1 and vol:
        vsize, dtype, serial, label_off = buf.unpack("<IIII", pos + vol)
        lnk.drive_type, lnk.serial = dtype, f"{serial:08X}"
        _ = vsize, label_off
    if flags & 1:
        lnk.local_base = _cstr(buf, pos, uni_base, True) if uni_base else _cstr(buf, pos, base)
    if flags & 2 and cnrl:
        c = pos + cnrl
        _sz, cflags, net_off, dev_off = buf.unpack("<IIII", c)
        lnk.net_name = _cstr(buf, c, net_off)
        lnk.device = _cstr(buf, c, dev_off) if cflags & 1 else None
    lnk.suffix = _cstr(buf, pos, suffix)
    return pos + total


def _string_data(buf: Buf, pos: int, lnk: _Lnk) -> int:
    unicode = bool(lnk.flags & 0x80)
    for bit, key in (
        (0x04, "name"),
        (0x08, "relative"),
        (0x10, "workdir"),
        (0x20, "args"),
        (0x40, "icon"),
    ):
        if not lnk.flags & bit:
            continue
        count = buf.u16(pos)
        n = count * (2 if unicode else 1)
        raw = buf.take(pos + 2, n)
        lnk.strings[key] = (
            raw.decode("utf-16-le", "backslashreplace") if unicode else decode(raw, "cp1252")
        )
        pos += 2 + n
    return pos


def _env_value(block: bytes) -> str | None:
    uni = utf16z(block[268 : 268 + 520])
    return uni or decode(block[8:268].split(b"\x00")[0], "cp1252") or None


def _extra(buf: Buf, pos: int, lnk: _Lnk) -> int:
    for _ in range(_MAX_BLOCKS):
        if pos + 4 > buf.size:
            lnk.blocks.append(-1)  # missing terminal block
            return buf.size
        size = buf.u32(pos)
        if size < 4:
            return pos + 4
        sig = buf.u32(pos + 4) if size >= 8 else 0
        block = buf.clamped(pos, size)
        lnk.blocks.append(sig)
        if sig == 0xA0000001:
            lnk.env = _env_value(block)
        elif sig == 0xA0000007:
            lnk.icon_env = _env_value(block)
        elif sig == 0xA0000003 and len(block) >= 0x60:
            lnk.machine = decode(block[16:32].split(b"\x00")[0], "cp1252") or None
            mac = block[32 + 16 + 10 : 32 + 16 + 16]
            lnk.mac = ":".join(f"{b:02x}" for b in mac) if len(mac) == 6 else None
        pos += size
    return pos


def parse_lnk(buf: Buf) -> _Lnk:
    """Parse all structures; raises :class:`ParseFailed` on a bad header."""
    if buf.u32(0) != 0x4C or buf.take(4, 16) != LNK_CLSID:
        raise ParseFailed("lnk", "bad header")
    lnk = _Lnk()
    lnk.flags, _attrs, ctime, atime, wtime, _fsize, lnk.icon_index, lnk.show = buf.unpack(
        "<IIQQQIiI", 20
    )
    lnk.times = [
        (k, t)
        for k, v in (("creation", ctime), ("access", atime), ("write", wtime))
        if (t := _filetime(v))
    ]
    pos = 0x4C
    if lnk.flags & 0x01:
        pos = _idlist(buf, pos, lnk)
    if lnk.flags & 0x02 and not lnk.flags & 0x100:
        pos = _link_info(buf, pos, lnk)
    pos = _string_data(buf, pos, lnk)
    lnk.end = _extra(buf, pos, lnk)
    return lnk


def _target(lnk: _Lnk) -> str | None:
    if lnk.local_base:
        return lnk.local_base + (lnk.suffix or "")
    if lnk.net_name:
        return lnk.net_name + ("\\" + lnk.suffix if lnk.suffix else "")
    return lnk.idlist_path or lnk.strings.get("relative") or lnk.env


def analyze_lnk(inp: AnalyzerInput) -> LnkModel:
    """Produce the :class:`LnkModel` (stdlib parser)."""
    with parse_guard("lnk"):
        lnk = parse_lnk(Buf(inp.data.buffer(), "lnk"))
        inp.budget.check()
        return LnkModel(
            target_path=_target(lnk),
            arguments=lnk.strings.get("args"),
            working_dir=lnk.strings.get("workdir"),
            icon_location=lnk.strings.get("icon") or lnk.icon_env,
            icon_index=lnk.icon_index,
            show_command=lnk.show,
            name_string=lnk.strings.get("name"),
            relative_path=lnk.strings.get("relative"),
            env_target=lnk.env,
            net_name=lnk.net_name,
            machine_id=lnk.machine,
            droid_mac=lnk.mac,
            structure_size=min(lnk.end, inp.data.size),
            parser="stdlib",
            volume_serial=lnk.serial,
            drive_type=lnk.drive_type,
            file_times=tuple(lnk.times),
            icon_env_location=lnk.icon_env,
            link_flags=lnk.flags,
            idlist_path=lnk.idlist_path,
            extra_block_signatures=tuple(lnk.blocks),
        )


register("lnk", AnalyzerSpec(key=LNK, applies_to=frozenset({FileType.LNK}), fn=analyze_lnk))
