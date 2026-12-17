"""``pe`` analyzer: stdlib PE backend (ADR-22; SEC-14/44).

Parses DOS/NT headers, section table, data directories, imports (normal and
delay-load), exports, the resource tree (depth <= 3 levels + loop guard),
TLS callbacks, debug/CodeView (PDB path, REPRO), the security directory
(presence, ``dwLength``, unverified CN strings), overlay, Rich header, CLR
header (``is_dotnet``), VersionInfo and manifest. Every header count is
clamped with ``min(declared, available, limit)``; structures are walked
iteratively. ``pefile`` is not required (``PeModel.native`` stays ``None``).

``PeImport.name_norm``: lower-case with a trailing ANSI/Wide ``A``/``W``
removed (``CreateProcessW`` -> ``createprocess``); ``Ex`` is kept so that
catalog sets such as ``virtualalloc``/``virtualallocex`` stay distinct.
"""

from __future__ import annotations

import array
import bisect
import hashlib
import itertools
import struct
from dataclasses import dataclass, field

from malscope.analyzers._common import Buf, clamp, decode, entropy, parse_guard, utf16z
from malscope.analyzers._register import register
from malscope.analyzers.base import AnalyzerInput, AnalyzerSpec
from malscope.core.errors import ParseFailed
from malscope.core.filetypes import GROUPS
from malscope.core.modelkeys import PE
from malscope.core.parsed import PeExport, PeImport, PeModel, PeResource, PeSection
from malscope.safety.limits import Budget

__all__ = ["PeHeaders", "analyze_pe", "normalize_import", "parse_headers", "pe_checksum"]

_MAX_SECTIONS = 1024
_MAX_DLLS = 4096
#: Bytes hashed for one entropy value (SECBUG-03g).
_MAX_ENTROPY_BYTES = 64 * 1024 * 1024
_MAX_SYMBOLS = 65536
_MAX_EXPORTS = 65536
_MAX_RESOURCES = 10000
_RT_NAMES = {
    1: "RT_CURSOR",
    2: "RT_BITMAP",
    3: "RT_ICON",
    4: "RT_MENU",
    5: "RT_DIALOG",
    6: "RT_STRING",
    7: "RT_FONTDIR",
    8: "RT_FONT",
    9: "RT_ACCELERATOR",
    10: "RT_RCDATA",
    11: "RT_MESSAGETABLE",
    12: "RT_GROUP_CURSOR",
    14: "RT_GROUP_ICON",
    16: "RT_VERSION",
    17: "RT_DLGINCLUDE",
    19: "RT_PLUGPLAY",
    20: "RT_VXD",
    21: "RT_ANICURSOR",
    22: "RT_ANIICON",
    23: "RT_HTML",
    24: "RT_MANIFEST",
}
_CN_OID = b"\x06\x03\x55\x04\x03"


def normalize_import(name: str) -> str:
    """Lower-case and strip a trailing ANSI/Wide suffix (``...A``/``...W``)."""
    if len(name) > 2 and name[-1] in "AW" and name[-2].islower():
        name = name[:-1]
    return name.lower()


@dataclass(slots=True)
class PeHeaders:
    """Raw header values needed by the parsers."""

    lfanew: int
    machine: int
    nsections: int
    timestamp: int
    characteristics: int
    opt_off: int
    is64: bool
    linker_major: int
    entry_point: int
    image_base: int
    file_align: int
    size_of_image: int
    size_of_headers: int
    checksum: int
    checksum_off: int
    subsystem: int
    dll_chars: int
    dirs: list[tuple[int, int]]
    sect_off: int
    warnings: list[str] = field(default_factory=list)


def parse_headers(buf: Buf) -> PeHeaders:
    """Parse DOS + NT headers.

    Raises:
        ParseFailed: No ``MZ``/``PE`` signature or truncated headers.
    """
    if buf.clamped(0, 2) != b"MZ":
        raise ParseFailed("pe", "no MZ")
    lfanew = buf.u32(0x3C)
    if buf.clamped(lfanew, 4) != b"PE\x00\x00":
        raise ParseFailed("pe", "no PE signature")
    machine, nsec, ts, _sym, _nsym, opt_size, chars = buf.unpack("<HHIIIHH", lfanew + 4)
    opt = lfanew + 24
    magic = buf.u16(opt)
    if magic not in (0x10B, 0x20B):
        raise ParseFailed("pe", "bad optional header magic")
    is64 = magic == 0x20B
    linker_major = buf.u8(opt + 2)
    ep = buf.u32(opt + 16)
    image_base = buf.u64(opt + 24) if is64 else buf.u32(opt + 28)
    file_align = buf.u32(opt + 36)
    size_image, size_headers, checksum = buf.unpack("<III", opt + 56)
    subsystem, dll_chars = buf.unpack("<HH", opt + 68)
    ndir_off = opt + (108 if is64 else 92)
    ndirs = min(buf.u32(ndir_off), 16)
    dirs = []
    for i in range(ndirs):
        if ndir_off + 4 + 8 * (i + 1) > buf.size:
            break
        dirs.append(buf.unpack("<II", ndir_off + 4 + 8 * i))
    read_dirs = len(dirs)
    dirs += [(0, 0)] * (16 - len(dirs))
    hdr = PeHeaders(
        lfanew,
        machine,
        nsec,
        ts,
        chars,
        opt,
        is64,
        linker_major,
        ep,
        image_base,
        file_align,
        size_image,
        size_headers,
        checksum,
        opt + 64,
        subsystem,
        dll_chars,
        [(int(a), int(b)) for a, b in dirs],
        opt + opt_size,
    )
    if ndirs < buf.u32(ndir_off):
        hdr.warnings.append("number_of_rva_and_sizes_clamped")
    if read_dirs < ndirs or hdr.sect_off + 40 * min(nsec, 1) > buf.size:
        hdr.warnings.append("truncated_headers")
    return hdr


class _Image:
    """Section-aware RVA mapping."""

    def __init__(self, buf: Buf, hdr: PeHeaders, sections: list[PeSection]) -> None:
        self.buf = buf
        self.hdr = hdr
        self.sections = sections
        self.warnings: list[str] = []
        # O(log n) RVA lookup (SECBUG-03g). Overlapping sections keep the
        # original "first in table order" semantics through the linear scan.
        spans = sorted(
            (s.virtual_address, s.virtual_address + max(s.virtual_size, s.raw_size), i)
            for i, s in enumerate(sections)
        )
        self._starts = [a for a, _, _ in spans]
        self._spans = spans
        self._overlap = any(b[0] < a[1] for a, b in itertools.pairwise(spans))

    def _raw_start(self, sec: PeSection) -> int:
        return sec.raw_offset & ~0x1FF if self.hdr.file_align >= 0x200 else sec.raw_offset

    def off(self, rva: int) -> int | None:
        """File offset of ``rva`` or ``None``."""
        if rva < self.hdr.size_of_headers and rva < self.buf.size:
            return rva
        sec = self._section_of(rva)
        if sec is None:
            return None
        delta = rva - sec.virtual_address
        if delta >= sec.raw_size:
            return None
        o = self._raw_start(sec) + delta
        return o if o < self.buf.size else None

    def _section_of(self, rva: int) -> PeSection | None:
        if self._overlap:
            for sec in self.sections:
                if (
                    sec.virtual_address
                    <= rva
                    < sec.virtual_address + max(sec.virtual_size, sec.raw_size)
                ):
                    return sec
            return None
        i = bisect.bisect_right(self._starts, rva) - 1
        if i < 0:
            return None
        start, end, idx = self._spans[i]
        return self.sections[idx] if start <= rva < end else None

    def cstr(self, rva: int, limit: int = 512) -> str | None:
        """ASCII string at ``rva``."""
        o = self.off(rva)
        return None if o is None else decode(self.buf.cstr(o, limit), "latin-1")


def _sections(buf: Buf, hdr: PeHeaders, budget: Budget) -> list[PeSection]:
    count = clamp(hdr.nsections, 0, (buf.size - hdr.sect_off) // 40, _MAX_SECTIONS)
    if count < hdr.nsections:
        hdr.warnings.append("section_count_clamped")
    out: list[PeSection] = []
    memo: dict[tuple[int, int], float] = {}
    for i in range(count):
        budget.check()
        raw_name, vsize, va, rsize, roff = buf.unpack("<8sIIII", hdr.sect_off + 40 * i)[:5]
        chars = buf.u32(hdr.sect_off + 40 * i + 36)
        name = decode(bytes(raw_name).rstrip(b"\x00"), "latin-1")
        size = clamp(rsize, roff, buf.size, buf.size) if roff < buf.size else 0
        ent = bounded_entropy(buf, roff, size, memo)
        out.append(PeSection(name, va, vsize, roff, rsize, chars, ent))
    return out


def bounded_entropy(buf: Buf, off: int, size: int, memo: dict[tuple[int, int], float]) -> float:
    """Entropy of ``buf[off:off+size]``, memoised and sampled to 64 MB (SECBUG-03g).

    1024 sections (or resources) that all claim the whole file used to cost
    1024 full passes; equal ranges are now computed once and every range is
    capped at ``_MAX_ENTROPY_BYTES``.
    """
    size = max(0, min(size, _MAX_ENTROPY_BYTES, buf.size - off)) if 0 <= off < buf.size else 0
    key = (off, size)
    found = memo.get(key)
    if found is None:
        found = round(entropy(buf.mv[off : off + size]), 4) if size else 0.0
        memo[key] = found
    return found


def _thunks(
    img: _Image, rva: int, is64: bool, budget: Budget, left: int
) -> list[tuple[str | None, int | None]]:
    out: list[tuple[str | None, int | None]] = []
    size, flag = (8, 1 << 63) if is64 else (4, 1 << 31)
    o = img.off(rva)
    while o is not None and len(out) < left and o + size <= img.buf.size:
        val = img.buf.u64(o) if is64 else img.buf.u32(o)
        if val == 0:
            break
        if val & flag:
            out.append((None, val & 0xFFFF))
        else:
            out.append((img.cstr((val & 0x7FFFFFFF) + 2), None))
        o += size
        budget.check()
    return out


def _imports(img: _Image, budget: Budget) -> list[PeImport]:
    rva, _size = img.hdr.dirs[1]
    out: list[PeImport] = []
    o = img.off(rva) if rva else None
    tables: set[int] = set()
    for _ in range(_MAX_DLLS):
        if o is None or o + 20 > img.buf.size or len(out) >= _MAX_SYMBOLS:
            break
        ilt, _ts, _fwd, name_rva, iat = img.buf.unpack("<IIIII", o)
        if not (ilt or name_rva or iat):
            break
        o += 20
        table = ilt or iat
        if table in tables:  # descriptors sharing one name table: read it once
            img.warnings.append("import_table_shared")
            continue
        tables.add(table)
        dll = img.cstr(name_rva) or ""
        for name, ordinal in _thunks(img, table, img.hdr.is64, budget, _MAX_SYMBOLS - len(out)):
            out.append(PeImport(dll, name, normalize_import(name) if name else None, ordinal))
    return out


def _delay_imports(img: _Image, budget: Budget, left: int = _MAX_SYMBOLS) -> list[PeImport]:
    """Delay-load imports; ``left`` is the global symbol budget (SECBUG-03f)."""
    rva, _size = img.hdr.dirs[13]
    out: list[PeImport] = []
    o = img.off(rva) if rva else None
    tables: set[int] = set()
    for _ in range(_MAX_DLLS):
        if o is None or o + 32 > img.buf.size or len(out) >= left:
            break
        attrs, name_rva, _h, _iat, int_rva = img.buf.unpack("<IIIII", o)
        if not name_rva:
            break
        o += 32
        base = 0 if attrs & 1 else img.hdr.image_base
        table = int_rva - base
        if table in tables:  # 4096 descriptors re-using one INT: read it once
            img.warnings.append("delay_import_table_shared")
            continue
        tables.add(table)
        dll = img.cstr(name_rva - base) or ""
        for name, ordinal in _thunks(img, table, img.hdr.is64, budget, left - len(out)):
            out.append(
                PeImport(
                    dll, name, normalize_import(name) if name else None, ordinal, delay_load=True
                )
            )
    return out


def _exports(
    img: _Image, stamps: dict[str, int], budget: Budget | None = None
) -> tuple[list[PeExport], str | None]:
    rva, size = img.hdr.dirs[0]
    o = img.off(rva) if rva else None
    if o is None:
        return [], None
    _c, ts, _ma, _mi, name_rva, base, nfunc, nnames, aof, aon, aoo = img.buf.unpack(
        "<IIHHIIIIIII", o
    )
    stamps["export"] = ts
    nfunc, nnames = min(nfunc, _MAX_EXPORTS), min(nnames, _MAX_EXPORTS)
    names: dict[int, str] = {}
    aon_o, aoo_o = img.off(aon), img.off(aoo)
    for i in range(nnames if aon_o is not None and aoo_o is not None else 0):
        if budget is not None and i & 0xFFF == 0:
            budget.check()
        if aon_o + 4 * i + 4 > img.buf.size or aoo_o + 2 * i + 2 > img.buf.size:  # type: ignore[operator]
            break
        idx = img.buf.u16(aoo_o + 2 * i)  # type: ignore[operator]
        names[idx] = img.cstr(img.buf.u32(aon_o + 4 * i)) or ""  # type: ignore[operator]
    out = []
    aof_o = img.off(aof)
    for i in range(nfunc if aof_o is not None else 0):
        if budget is not None and i & 0xFFF == 0:
            budget.check()
        if aof_o + 4 * i + 4 > img.buf.size:  # type: ignore[operator]
            break
        func = img.buf.u32(aof_o + 4 * i)  # type: ignore[operator]
        if func == 0 and i not in names:
            continue
        fwd = img.cstr(func) if rva <= func < rva + size else None
        out.append(PeExport(names.get(i), base + i, fwd, None if fwd else func))
    return out, img.cstr(name_rva)


def _res_name(img: _Image, base_off: int, value: int) -> str:
    if value & 0x80000000:
        o = base_off + (value & 0x7FFFFFFF)
        n = min(img.buf.u16(o), 256)
        return decode(img.buf.clamped(o + 2, 2 * n), "utf-16-le")
    return str(value)


def _resources(img: _Image, budget: Budget, stamps: dict[str, int]) -> list[PeResource]:
    rva, _size = img.hdr.dirs[2]
    base = img.off(rva) if rva else None
    if base is None:
        return []
    stamps["resource"] = img.buf.u32(base + 4)
    out: list[PeResource] = []
    memo: dict[tuple[int, int], float] = {}
    seen: set[int] = set()
    stack: list[tuple[int, tuple[str, ...]]] = [(base, ())]
    while stack and len(out) < _MAX_RESOURCES:
        budget.check()
        d_off, path = stack.pop()
        if d_off in seen or len(path) > 3:
            img.warnings.append("resource_loop_or_depth")
            continue
        seen.add(d_off)
        n_named, n_id = img.buf.unpack("<HH", d_off + 12)
        for i in range(min(n_named + n_id, 4096)):
            e = d_off + 16 + 8 * i
            name_val, data_val = img.buf.unpack("<II", e)
            label = _res_name(img, base, name_val)
            if data_val & 0x80000000:
                stack.append((base + (data_val & 0x7FFFFFFF), (*path, label)))
                continue
            data_rva, dsize = img.buf.unpack("<II", base + data_val)
            doff = img.off(data_rva)
            if doff is None:
                img.warnings.append("resource_data_unmapped")
                continue
            dsize = clamp(dsize, doff, img.buf.size, img.buf.size)
            tname = path[0] if path else label
            tname = _RT_NAMES.get(int(tname), tname) if tname.isdigit() else tname
            name = path[1] if len(path) > 1 else label
            lang = int(label) if label.isdigit() and len(path) >= 2 else 0
            out.append(
                PeResource(
                    tname,
                    name,
                    lang,
                    doff,
                    dsize,
                    bounded_entropy(img.buf, doff, dsize, memo),
                )
            )
    return sorted(out, key=lambda r: r.offset)


def _tls(img: _Image) -> list[int]:
    rva, _ = img.hdr.dirs[9]
    o = img.off(rva) if rva else None
    if o is None:
        return []
    cb_va = img.buf.u64(o + 24) if img.hdr.is64 else img.buf.u32(o + 12)
    if not cb_va:
        return []
    out: list[int] = []
    p = img.off(cb_va - img.hdr.image_base)
    size = 8 if img.hdr.is64 else 4
    while p is not None and len(out) < 64 and p + size <= img.buf.size:
        va = img.buf.u64(p) if img.hdr.is64 else img.buf.u32(p)
        if not va:
            break
        out.append(va - img.hdr.image_base)
        p += size
    return out


def _debug(img: _Image, stamps: dict[str, int]) -> tuple[list[int], str | None]:
    rva, size = img.hdr.dirs[6]
    o = img.off(rva) if rva else None
    types: list[int] = []
    pdb = None
    for i in range(min(size // 28, 64) if o is not None else 0):
        _c, ts, _ma, _mi, typ, dsize, _drva, ptr = img.buf.unpack("<IIHHIIII", o + 28 * i)  # type: ignore[operator]
        types.append(typ)
        stamps.setdefault("debug", ts)
        if typ == 2 and dsize >= 24 and img.buf.clamped(ptr, 4) == b"RSDS":
            pdb = decode(img.buf.cstr(ptr + 24, min(dsize, 1024)))
        elif typ == 2 and img.buf.clamped(ptr, 4) == b"NB10":
            pdb = decode(img.buf.cstr(ptr + 16, min(dsize, 1024)))
    return types, pdb


def _common_names(blob: bytes) -> list[str]:
    out: list[str] = []
    pos = blob.find(_CN_OID)
    while pos >= 0 and len(out) < 16:
        tag_off = pos + len(_CN_OID)
        if tag_off + 2 <= len(blob) and blob[tag_off] in (0x0C, 0x13, 0x14, 0x16, 0x1E):
            n = blob[tag_off + 1]
            if n < 0x80:
                raw = blob[tag_off + 2 : tag_off + 2 + n]
                text = raw.decode("utf-16-be", "replace") if blob[tag_off] == 0x1E else decode(raw)
                if text not in out:
                    out.append(text)
        pos = blob.find(_CN_OID, pos + 1)
    return out


def _security(buf: Buf, hdr: PeHeaders) -> tuple[int | None, int, int | None, list[str]]:
    off, size = hdr.dirs[4]
    if not off or not size or off >= buf.size:
        return None, 0, None, []
    length = buf.u32(off) if off + 8 <= buf.size else None
    blob = buf.clamped(off + 8, min(size, 1 << 20))
    return off, size, length, _common_names(blob)


def _rich(buf: Buf, lfanew: int) -> tuple[tuple[int, int, int], ...] | None:
    head = buf.clamped(0, min(lfanew, 0x1000))
    end = head.find(b"Rich")
    if end < 0 or end + 8 > len(head):
        return None
    (key,) = struct.unpack_from("<I", head, end + 4)
    start = -1
    for pos in range(end - 4, 0x3F, -4):
        if struct.unpack_from("<I", head, pos)[0] ^ key == 0x536E6144:
            start = pos
            break
    if start < 0:
        return None
    out: list[tuple[int, int, int]] = []
    for pos in range(start + 16, end, 8):
        comp, count = struct.unpack_from("<II", head, pos)
        comp ^= key
        out.append((comp >> 16, comp & 0xFFFF, count ^ key))
    return tuple(out)


def _vs_strings(data: bytes) -> dict[str, str]:
    """Collect ``String`` key/value pairs from a VS_VERSIONINFO blob (iterative, bounded)."""
    out: dict[str, str] = {}
    stack = [(0, len(data), 0)]
    while stack and len(out) < 256:
        start, end, depth = stack.pop()
        pos = start
        while pos + 6 <= end and depth < 6:
            wlen, vlen, wtype = struct.unpack_from("<HHH", data, pos)
            if wlen < 6:
                break
            node_end = min(pos + wlen, end)
            key = utf16z(data[pos + 6 : node_end])
            vstart = (pos + 6 + 2 * len(key) + 2 + 3) & ~3
            if wtype == 1 and vlen and depth >= 3:
                out[key] = utf16z(data[vstart : vstart + 2 * vlen])
            else:
                child = (vstart + (vlen * (2 if wtype == 1 else 1)) + 3) & ~3
                if key in ("VS_VERSION_INFO",):
                    child = (vstart + vlen + 3) & ~3
                stack.append((child, node_end, depth + 1))
            pos = (node_end + 3) & ~3
    return out


def pe_checksum(mv: memoryview, checksum_off: int) -> int:
    """PE optional-header checksum (loader algorithm, vectorised with ``array``)."""
    size = len(mv)
    even = mv[: size - size % 2].tobytes()
    words = array.array("H", even)
    if checksum_off + 4 <= len(even):
        words[checksum_off // 2] = 0
        words[checksum_off // 2 + 1] = 0
    total = sum(words) + (mv[size - 1] if size % 2 else 0)
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (total + size) & 0xFFFFFFFF


def _imphash(imports: list[PeImport]) -> str | None:
    parts = []
    for imp in imports:
        if imp.delay_load:
            continue
        dll = imp.dll.lower()
        for ext in (".dll", ".ocx", ".sys"):
            if dll.endswith(ext):
                dll = dll[: -len(ext)]
        fn = imp.name.lower() if imp.name else f"ord{imp.ordinal}"
        parts.append(f"{dll}.{fn}")
    return (
        hashlib.md5(",".join(parts).encode(), usedforsecurity=False).hexdigest() if parts else None
    )


def _overlay(buf: Buf, sections: list[PeSection], hdr: PeHeaders) -> tuple[int | None, int]:
    end = max([hdr.size_of_headers] + [s.raw_offset + s.raw_size for s in sections if s.raw_size])
    end = min(end, buf.size)
    return (end, buf.size - end) if end < buf.size else (None, 0)


def _version_and_manifest(
    buf: Buf, resources: list[PeResource]
) -> tuple[dict[str, str], str | None]:
    info: dict[str, str] = {}
    manifest = None
    for r in resources:
        if r.type_name == "RT_VERSION" and not info:
            info = _vs_strings(buf.clamped(r.offset, min(r.size, 65536)))
        elif r.type_name == "RT_MANIFEST" and manifest is None:
            manifest = decode(buf.clamped(r.offset, min(r.size, 65536))).lstrip("﻿")
    return info, manifest


def analyze_pe(inp: AnalyzerInput) -> PeModel:
    """Produce the :class:`PeModel` with the stdlib backend."""
    with parse_guard("pe"):
        buf = Buf(inp.data.buffer(), "pe")
        hdr = parse_headers(buf)
        sections = _sections(buf, hdr, inp.budget)
        img = _Image(buf, hdr, sections)
        stamps: dict[str, int] = {}
        imports = _imports(img, inp.budget)
        imports += _delay_imports(img, inp.budget, _MAX_SYMBOLS - len(imports))
        exports, _dll_name = _exports(img, stamps, inp.budget)
        resources = _resources(img, inp.budget, stamps)
        debug_types, pdb = _debug(img, stamps)
        sec_off, sec_size, cert_len, cns = _security(buf, hdr)
        overlay_off, overlay_size = _overlay(buf, sections, hdr)
        version_info, manifest = _version_and_manifest(buf, resources)
        tls = _tls(img)
        clr_rva, clr_size = hdr.dirs[14]
        return PeModel(
            machine=hdr.machine,
            is_64bit=hdr.is64,
            is_dll=bool(hdr.characteristics & 0x2000),
            is_driver=hdr.subsystem == 1,
            subsystem=hdr.subsystem,
            timestamp=hdr.timestamp,
            entry_point_rva=hdr.entry_point,
            image_base=hdr.image_base,
            dll_characteristics=hdr.dll_chars,
            checksum=hdr.checksum,
            computed_checksum=pe_checksum(buf.mv, hdr.checksum_off),
            sections=tuple(sections),
            imports=tuple(imports),
            exports=tuple(exports),
            resources=tuple(resources),
            overlay_offset=overlay_off,
            overlay_size=overlay_size,
            has_tls_callbacks=bool(tls),
            tls_callbacks=tuple(tls),
            security_dir_offset=sec_off,
            security_dir_size=sec_size,
            version_info=version_info,
            manifest=manifest,
            rich_header=_rich(buf, hdr.lfanew),
            pdb_path=pdb,
            imphash=_imphash(imports),
            is_dotnet=bool(clr_rva and clr_size),
            warnings=tuple(dict.fromkeys(hdr.warnings + img.warnings)),
            linker_major=hdr.linker_major,
            debug_entry_types=tuple(debug_types),
            directory_timestamps=stamps,
            certificate_length=cert_len,
            signer_common_names=tuple(cns),
        )


register("pe", AnalyzerSpec(key=PE, applies_to=GROUPS["pe_group"], fn=analyze_pe))
