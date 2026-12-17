"""``dotnet`` analyzer: minimal stdlib ECMA-335 metadata reader (ADR-22).

Reads the CLR header, metadata root, stream headers, ``#Strings``/``#US``/
``#GUID``/``#Blob`` heaps and the ``#~`` (or ``#-``) table stream using the
full table schema (II.22) so row sizes are exact for every table mix. The
tables surfaced are TypeRef, TypeDef, MethodDef, MemberRef, CustomAttribute,
ModuleRef, ImplMap, Assembly and ManifestResource. ``dnfile`` is not needed.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass

from malscope.analyzers._common import Buf, decode, parse_guard
from malscope.analyzers._register import register
from malscope.analyzers.base import AnalyzerInput, AnalyzerSpec
from malscope.analyzers.pe import _Image, _sections, parse_headers
from malscope.core.errors import ParseFailed
from malscope.core.filetypes import FileType
from malscope.core.modelkeys import DOTNET
from malscope.core.parsed import DotnetModel

__all__ = ["MetadataTables", "analyze_dotnet", "read_metadata"]

_MAX_ROWS = 1_000_000
_MAX_US = 20_000
_NATIVE_AOT_MARKERS = (b"__managed__Main", b"S_P_CoreLib_", b"RhpNewFast")

# Coded index definitions: name -> (tag bits, tables)
_CODED: dict[str, tuple[int, tuple[int, ...]]] = {
    "TypeDefOrRef": (2, (0x02, 0x01, 0x1B)),
    "HasConstant": (2, (0x04, 0x08, 0x17)),
    "HasCustomAttribute": (
        5,
        (
            0x06,
            0x04,
            0x01,
            0x02,
            0x08,
            0x09,
            0x0A,
            0x00,
            0x0E,
            0x17,
            0x14,
            0x11,
            0x1A,
            0x1B,
            0x20,
            0x23,
            0x26,
            0x27,
            0x28,
            0x2A,
            0x2C,
            0x2B,
        ),
    ),
    "HasFieldMarshal": (1, (0x04, 0x08)),
    "HasDeclSecurity": (2, (0x02, 0x06, 0x20)),
    "MemberRefParent": (3, (0x02, 0x01, 0x1A, 0x06, 0x1B)),
    "HasSemantics": (1, (0x14, 0x17)),
    "MethodDefOrRef": (1, (0x06, 0x0A)),
    "MemberForwarded": (1, (0x04, 0x06)),
    "Implementation": (2, (0x26, 0x23, 0x27)),
    "CustomAttributeType": (3, (0xFF, 0xFF, 0x06, 0x0A, 0xFF)),
    "ResolutionScope": (2, (0x00, 0x1A, 0x23, 0x01)),
    "TypeOrMethodDef": (1, (0x02, 0x06)),
}

# Column kinds: "u1"/"u2"/"u4" fixed, "S" string, "G" guid, "B" blob, int = simple index
# into that table, other str = coded index name.
_SCHEMA: dict[int, tuple[object, ...]] = {
    0x00: ("u2", "S", "G", "G", "G"),
    0x01: ("ResolutionScope", "S", "S"),
    0x02: ("u4", "S", "S", "TypeDefOrRef", 0x04, 0x06),
    0x03: (0x04,),
    0x04: ("u2", "S", "B"),
    0x05: (0x06,),
    0x06: ("u4", "u2", "u2", "S", "B", 0x08),
    0x07: (0x08,),
    0x08: ("u2", "u2", "S"),
    0x09: (0x02, "TypeDefOrRef"),
    0x0A: ("MemberRefParent", "S", "B"),
    0x0B: ("u2", "HasConstant", "B"),
    0x0C: ("HasCustomAttribute", "CustomAttributeType", "B"),
    0x0D: ("HasFieldMarshal", "B"),
    0x0E: ("u2", "HasDeclSecurity", "B"),
    0x0F: ("u2", "u4", 0x02),
    0x10: ("u4", 0x04),
    0x11: ("B",),
    0x12: (0x02, 0x14),
    0x13: (0x14,),
    0x14: ("u2", "S", "TypeDefOrRef"),
    0x15: (0x02, 0x17),
    0x16: (0x17,),
    0x17: ("u2", "S", "B"),
    0x18: ("u2", 0x06, "HasSemantics"),
    0x19: (0x02, "MethodDefOrRef", "MethodDefOrRef"),
    0x1A: ("S",),
    0x1B: ("B",),
    0x1C: ("u2", "MemberForwarded", "S", 0x1A),
    0x1D: ("u4", 0x04),
    0x1E: ("u4", "u4"),
    0x1F: ("u4",),
    0x20: ("u4", "u2", "u2", "u2", "u2", "u4", "B", "S", "S"),
    0x21: ("u4",),
    0x22: ("u4", "u4", "u4"),
    0x23: ("u2", "u2", "u2", "u2", "u4", "B", "S", "S", "B"),
    0x24: ("u4", 0x23),
    0x25: ("u4", "u4", "u4", 0x23),
    0x26: ("u4", "S", "B"),
    0x27: ("u4", "u4", "S", "S", "Implementation"),
    0x28: ("u4", "u4", "S", "Implementation"),
    0x29: (0x02, 0x02),
    0x2A: ("u2", "u2", "TypeOrMethodDef", "S"),
    0x2B: ("MethodDefOrRef", "B"),
    0x2C: (0x2A, "TypeDefOrRef"),
}


@dataclass(slots=True)
class MetadataTables:
    """Decoded table rows (column values as ints) plus heaps."""

    rows: dict[int, list[tuple[int, ...]]]
    strings: bytes
    us: bytes
    guid: bytes
    blob: bytes
    version: str
    stream_names: tuple[str, ...]

    def s(self, idx: int) -> str:
        """``#Strings`` heap lookup."""
        if idx >= len(self.strings):
            return ""
        end = self.strings.find(b"\x00", idx)
        return decode(self.strings[idx : end if end >= 0 else idx + 1024])

    def b(self, idx: int) -> bytes:
        """``#Blob`` heap lookup (compressed length prefix)."""
        if idx >= len(self.blob):
            return b""
        n, pos = _cuint(self.blob, idx)
        return self.blob[pos : pos + n]


def _cuint(data: bytes, pos: int) -> tuple[int, int]:
    first = data[pos]
    if first & 0x80 == 0:
        return first, pos + 1
    if first & 0xC0 == 0x80:
        return ((first & 0x3F) << 8) | data[pos + 1], pos + 2
    return struct.unpack_from(">I", data, pos)[0] & 0x1FFFFFFF, pos + 4


def _col_size(kind: object, counts: dict[int, int], heap: int) -> int:
    if kind in ("u1", "u2", "u4"):
        return int(str(kind)[1])
    if kind in ("S", "G", "B"):
        return 4 if heap & {"S": 1, "G": 2, "B": 4}[str(kind)] else 2
    if isinstance(kind, str):
        bits, tables = _CODED[kind]
        biggest = max(counts.get(t, 0) for t in tables)
        return 2 if biggest < (1 << (16 - bits)) else 4
    if not isinstance(kind, int):
        raise ParseFailed("dotnet", "bad schema")
    return 2 if counts.get(kind, 0) < 0x10000 else 4


def _read_tables(
    stream: bytes, heaps: dict[str, bytes], version: str, names: tuple[str, ...]
) -> MetadataTables:
    heap, valid = stream[6], struct.unpack_from("<Q", stream, 8)[0]
    present = [t for t in range(64) if valid >> t & 1]
    pos = 24
    counts: dict[int, int] = {}
    for t in present:
        counts[t] = min(struct.unpack_from("<I", stream, pos)[0], _MAX_ROWS)
        pos += 4
    if heap & 0x40:
        pos += 4
    rows: dict[int, list[tuple[int, ...]]] = {}
    for t in present:
        if t not in _SCHEMA:
            raise ParseFailed("dotnet", f"unknown table 0x{t:02x}")
        sizes = [_col_size(k, counts, heap) for k in _SCHEMA[t]]
        fmt = "<" + "".join({1: "B", 2: "H", 4: "I"}[s] for s in sizes)
        width = struct.calcsize(fmt)
        n = min(counts[t], max(0, (len(stream) - pos) // max(width, 1)))
        rows[t] = [struct.unpack_from(fmt, stream, pos + i * width) for i in range(n)]
        pos += counts[t] * width
    return MetadataTables(
        rows,
        heaps.get("#Strings", b""),
        heaps.get("#US", b""),
        heaps.get("#GUID", b""),
        heaps.get("#Blob", b""),
        version,
        names,
    )


def read_metadata(buf: Buf, md_off: int, md_size: int) -> MetadataTables:
    """Parse the metadata root at file offset ``md_off``.

    Raises:
        ParseFailed: Missing ``BSJB`` signature or table stream.
    """
    md = buf.clamped(md_off, md_size)
    if md[:4] != b"BSJB":
        raise ParseFailed("dotnet", "no metadata signature")
    vlen = struct.unpack_from("<I", md, 12)[0]
    version = decode(md[16 : 16 + min(vlen, 256)].split(b"\x00")[0])
    pos = 16 + vlen + 2
    nstreams = struct.unpack_from("<H", md, pos)[0]
    pos += 2
    heaps: dict[str, bytes] = {}
    names = []
    for _ in range(min(nstreams, 16)):
        off, size = struct.unpack_from("<II", md, pos)
        end = md.find(b"\x00", pos + 8)
        name = decode(md[pos + 8 : end])
        names.append(name)
        heaps[name] = md[off : off + size]
        pos = (end + 4) & ~3
    table = heaps.get("#~") or heaps.get("#-")
    if table is None:
        raise ParseFailed("dotnet", "no table stream")
    return _read_tables(table, heaps, version, tuple(names))


def _type_name(md: MetadataTables, coded: int, kind: str) -> str:
    bits, tables = _CODED[kind]
    table, idx = tables[coded & ((1 << bits) - 1)], coded >> bits
    rows = md.rows.get(table, [])
    if not 0 < idx <= len(rows):
        return "?"
    row = rows[idx - 1]
    if table == 0x01:  # TypeRef: scope, name, ns
        return f"{md.s(row[2])}.{md.s(row[1])}".lstrip(".")
    if table == 0x02:  # TypeDef: flags, name, ns
        return f"{md.s(row[2])}.{md.s(row[1])}".lstrip(".")
    if table == 0x1A:
        return md.s(row[0])
    if table == 0x06:
        return md.s(row[3])
    return "?"


def _user_strings(md: MetadataTables) -> list[str]:
    out: list[str] = []
    pos = 1
    data = md.us
    while pos < len(data) and len(out) < _MAX_US:
        n, start = _cuint(data, pos)
        if n == 0:
            pos = start
            continue
        text = data[start : start + n - 1].decode("utf-16-le", "backslashreplace")
        if text:
            out.append(text)
        pos = start + n
    return out


def _custom_attributes(md: MetadataTables) -> tuple[list[str], str | None]:
    names: list[str] = []
    typelib = None
    for _parent, ctor, value in md.rows.get(0x0C, []):
        tag, idx = ctor & 7, ctor >> 3
        cls = "?"
        if tag == 3 and 0 < idx <= len(md.rows.get(0x0A, [])):
            cls = _type_name(md, md.rows[0x0A][idx - 1][0], "MemberRefParent")
        elif tag == 2 and 0 < idx <= len(md.rows.get(0x06, [])):
            cls = "MethodDef:" + md.s(md.rows[0x06][idx - 1][3])
        if cls not in names:
            names.append(cls)
        if cls.endswith("GuidAttribute"):
            blob = md.b(value)
            if blob[:2] == b"\x01\x00" and len(blob) > 3:
                n, p = _cuint(blob, 2)
                typelib = decode(blob[p : p + n])
    return names, typelib


def _resources(md: MetadataTables, res_base: int | None) -> list[tuple[str, int, int]]:
    out = []
    for off, _flags, name, impl in md.rows.get(0x28, []):
        if impl == 0 and res_base is not None:
            out.append((md.s(name), res_base + off + 4, -1))
        else:
            out.append((md.s(name), -1, 0))
    return out


def analyze_dotnet(inp: AnalyzerInput) -> DotnetModel:
    """Produce the :class:`DotnetModel` (stdlib metadata reader)."""
    with parse_guard("dotnet"):
        buf = Buf(inp.data.buffer(), "dotnet")
        hdr = parse_headers(buf)
        img = _Image(buf, hdr, _sections(buf, hdr, inp.budget))
        clr_rva, _clr_size = hdr.dirs[14]
        clr_off = img.off(clr_rva) if clr_rva else None
        if clr_off is None:
            raw = buf.clamped(0, min(buf.size, 64 * 1024 * 1024))
            aot = any(m in raw for m in _NATIVE_AOT_MARKERS)
            return DotnetModel(None, (), (), (), (), (), is_native_aot=aot)
        md_rva, md_size, _flags, _ep, res_rva, _res_size = buf.unpack("<IIIIII", clr_off + 8)
        md_off = img.off(md_rva)
        if md_off is None:
            raise ParseFailed("dotnet", "metadata unmapped")
        md = read_metadata(buf, md_off, md_size)
        inp.budget.check()
        res_base = img.off(res_rva) if res_rva else None
        resources = []
        for name, off, _ in _resources(md, res_base):
            size = buf.u32(off - 4) if off >= 4 and off <= buf.size else 0
            resources.append((name, off, min(size, max(0, buf.size - off))))
        member_refs = tuple(
            f"{_type_name(md, cls, 'MemberRefParent')}::{md.s(name)}"
            for cls, name, _sig in md.rows.get(0x0A, [])
        )
        modrefs = [md.s(r[0]) for r in md.rows.get(0x1A, [])]
        methods = md.rows.get(0x06, [])
        pinvoke = []
        for _f, _fwd, name_idx, scope in md.rows.get(0x1C, []):
            dll = modrefs[scope - 1] if 0 < scope <= len(modrefs) else "?"
            pinvoke.append((dll, md.s(name_idx)))
        attrs, typelib = _custom_attributes(md)
        asm = md.rows.get(0x20, [])
        return DotnetModel(
            runtime_version=md.version or None,
            type_refs=tuple(
                f"{md.s(r[2])}.{md.s(r[1])}".lstrip(".") for r in md.rows.get(0x01, [])
            ),
            member_refs=member_refs,
            user_strings=tuple(_user_strings(md)),
            resources=tuple(resources),
            pinvoke=tuple(pinvoke),
            assembly_name=md.s(asm[0][7]) if asm else None,
            type_defs=tuple(
                f"{md.s(r[2])}.{md.s(r[1])}".lstrip(".") for r in md.rows.get(0x02, [])
            ),
            method_defs=tuple(md.s(r[3]) for r in methods),
            custom_attributes=tuple(attrs),
            typelib_guid=typelib,
            stream_names=md.stream_names,
        )


register(
    "dotnet", AnalyzerSpec(key=DOTNET, applies_to=frozenset({FileType.DOTNET}), fn=analyze_dotnet)
)
