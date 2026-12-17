"""MS-OVBA decompression and ``dir`` stream parsing (stdlib, ADR-22).

Only *decompression* of VBA source text; p-code is never interpreted and no
VBA expression is ever evaluated (SEC-33/45).
"""

from __future__ import annotations

import struct
from dataclasses import dataclass

from malscope.analyzers._cfb import Cfb
from malscope.analyzers._common import decode
from malscope.core.parsed import VbaModule

__all__ = ["VbaProjectInfo", "extract_vba", "ovba_decompress", "parse_dir_stream"]

_MAX_OUT = 16 * 1024 * 1024


def _copy_token(token: int, dpos: int) -> tuple[int, int]:
    bitcount = max((dpos - 1).bit_length(), 4)
    length = (token & (0xFFFF >> bitcount)) + 3
    offset = (token >> (16 - bitcount)) + 1
    return offset, length


def _chunk(data: bytes, pos: int, end: int, out: bytearray, max_out: int) -> None:
    start = len(out)
    while pos < end:
        flags = data[pos]
        pos += 1
        for bit in range(8):
            if pos >= end:
                break
            if not flags & (1 << bit):
                out.append(data[pos])
                pos += 1
                continue
            if pos + 2 > end:
                raise ValueError("truncated copy token")
            (token,) = struct.unpack_from("<H", data, pos)
            pos += 2
            offset, length = _copy_token(token, len(out) - start)
            if offset > len(out) - start:
                raise ValueError("copy token before chunk start")
            for _ in range(length):
                out.append(out[-offset])
            if len(out) > max_out:
                raise ValueError("vba output too large")


def ovba_decompress(data: bytes, max_out: int = _MAX_OUT) -> bytes:
    """Decompress an MS-OVBA 2.4.1 container.

    Raises:
        ValueError: Bad signature, malformed chunk or output above ``max_out``.
    """
    if not data or data[0] != 1:
        raise ValueError("bad ovba signature")
    out = bytearray()
    pos = 1
    while pos + 2 <= len(data):
        (hdr,) = struct.unpack_from("<H", data, pos)
        size = (hdr & 0x0FFF) + 3
        end = min(pos + size, len(data))
        pos += 2
        if hdr & 0x8000:
            _chunk(data, pos, end, out, max_out)
        else:
            out += data[pos : pos + 4096]
        pos = end
        if len(out) > max_out:
            raise ValueError("vba output too large")
    return bytes(out)


@dataclass(frozen=True, slots=True)
class VbaProjectInfo:
    """Parsed ``dir`` stream: code page and ``(module, stream, text_offset)``."""

    codepage: int
    modules: tuple[tuple[str, str, int], ...]


def _cp_name(codepage: int) -> str:
    name = f"cp{codepage}"
    try:
        "".encode(name)
    except LookupError:
        return "cp1252"
    return name


def parse_dir_stream(dec: bytes) -> VbaProjectInfo:  # noqa: C901 - flat record switch
    """Parse the decompressed ``dir`` stream records (generic id/size walk).

    ``PROJECTVERSION`` (0x0009) is special: its size field says 4 but 6 bytes follow.
    """
    pos = 0
    codepage = 1252
    modules: list[tuple[str, str, int]] = []
    cur: dict[str, object] = {}
    while pos + 6 <= len(dec):
        rid, size = struct.unpack_from("<HI", dec, pos)
        pos += 6
        if rid == 0x0009:
            pos += 6
            continue
        body = dec[pos : pos + size]
        pos += size
        if rid == 0x0003 and len(body) >= 2:
            codepage = struct.unpack_from("<H", body)[0]
        elif rid == 0x0019:
            cur = {"name": decode(body, _cp_name(codepage))}
        elif rid == 0x0047 and cur:
            cur["name"] = decode(body, "utf-16-le")
        elif rid == 0x001A and cur:
            cur["stream"] = decode(body, _cp_name(codepage))
        elif rid == 0x0032 and cur:
            cur["stream"] = decode(body, "utf-16-le")
        elif rid == 0x0031 and cur and len(body) >= 4:
            cur["offset"] = struct.unpack_from("<I", body)[0]
        elif rid == 0x002B and cur:
            name = str(cur.get("name", ""))
            stream = str(cur.get("stream", name))
            offset = cur.get("offset", 0)
            modules.append((name, stream, offset if isinstance(offset, int) else 0))
            cur = {}
        elif rid == 0x0010:
            break
    return VbaProjectInfo(codepage, tuple(modules))


def extract_vba(cfb: Cfb, *, max_modules: int = 1000) -> tuple[list[VbaModule], list[str]]:
    """Return decompressed modules of every VBA project in ``cfb`` and defects.

    A project is any storage named ``VBA`` that holds a ``dir`` stream.
    """
    modules: list[VbaModule] = []
    defects: list[str] = []
    for entry in cfb.streams():
        parts = entry.path.split("/")
        if len(parts) < 2 or parts[-1].lower() != "dir" or parts[-2].lower() != "vba":
            continue
        vba_path = "/".join(parts[:-1])
        try:
            info = parse_dir_stream(ovba_decompress(cfb.read(entry)))
        except ValueError:
            defects.append(f"vba_dir_invalid:{vba_path}")
            continue
        for name, stream, offset in info.modules[:max_modules]:
            mod = cfb.find(f"{vba_path}/{stream}")
            if mod is None:
                defects.append(f"vba_module_missing:{stream}")
                continue
            raw = cfb.read(mod)
            try:
                code = decode(ovba_decompress(raw[offset:]), _cp_name(info.codepage))
            except ValueError:
                defects.append(f"vba_module_invalid:{stream}")
                continue
            modules.append(VbaModule(name=name, stream_path=mod.path, code=code))
    return modules, defects
