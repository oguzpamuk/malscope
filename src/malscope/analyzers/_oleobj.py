r"""Shared parsers for embedded OLE objects and Office binary structures.

* ``Ole10Native`` (OLE Package) streams, OLE1 ``EmbeddedObject`` headers
  (RTF ``\\objdata``), URL/File moniker detection.
* Property sets (``\\x05SummaryInformation``) and ``\\x01CompObj`` ProgIDs.
* BIFF8 ``Workbook`` globals: BOUNDSHEET, NAME, FILEPASS.

All offsets are clamped; no structure is trusted.
"""

from __future__ import annotations

import re
import struct
from dataclasses import dataclass

from malscope.analyzers._common import decode
from malscope.core.parsed import OfficeSheet

__all__ = [
    "MONIKER_CLSIDS",
    "NativePackage",
    "Ole1Object",
    "find_moniker_urls",
    "parse_biff_globals",
    "parse_compobj_progid",
    "parse_ole1",
    "parse_ole10native",
    "parse_property_set",
]

URL_MONIKER = bytes.fromhex("e0c9ea79f9bace118c8200aa004ba90b")
FILE_MONIKER = bytes.fromhex("0303000000000000c000000000000046")
MONIKER_CLSIDS = {
    URL_MONIKER: "{79EAC9E0-BAF9-11CE-8C82-00AA004BA90B}",
    FILE_MONIKER: "{00000303-0000-0000-C000-000000000046}",
}
_URL16 = re.compile(
    rb"(?:(?:h\x00t\x00t\x00p\x00(?:s\x00)?|f\x00i\x00l\x00e\x00):\x00/\x00/\x00|\\\x00\\\x00)(?:[\x21-\x7e]\x00){1,2048}"
)
_URL8 = re.compile(rb"(?:https?|file)://[\x21-\x7e]{1,2048}")
_PROPS = {
    2: "title",
    3: "subject",
    4: "author",
    5: "keywords",
    6: "comments",
    7: "template",
    8: "last_author",
    9: "revision",
    18: "app_name",
}
_DOC_PROPS = {14: "manager", 15: "company"}
_BUILTIN_NAMES = (
    "Consolidate_Area",
    "Auto_Open",
    "Auto_Close",
    "Extract",
    "Database",
    "Criteria",
    "Print_Area",
    "Print_Titles",
    "Recorder",
    "Data_Form",
    "Auto_Activate",
    "Auto_Deactivate",
    "Sheet_Title",
    "_FilterDatabase",
)
_SHEET_KIND = {0: "worksheet", 1: "macrosheet", 2: "chartsheet", 6: "vbmodule"}
_SHEET_STATE = {0: "visible", 1: "hidden", 2: "veryHidden"}


@dataclass(frozen=True, slots=True)
class NativePackage:
    """Parsed ``Ole10Native`` stream; payload is ``data[offset:offset+size]``."""

    label: str | None
    source_path: str | None
    temp_path: str | None
    offset: int
    size: int


def _cstr(data: bytes, pos: int, limit: int = 1024) -> tuple[str, int]:
    end = data.find(b"\x00", pos, pos + limit)
    if end < 0:
        raise ValueError("unterminated string")
    return decode(data[pos:end], "cp1252"), end + 1


def parse_ole10native(data: bytes) -> NativePackage:
    r"""Parse an ``\\x01Ole10Native`` stream.

    Falls back to "raw payload after the size field" when the package header
    is absent (non-Package native data).

    Raises:
        ValueError: If the stream is too short.
    """
    if len(data) < 6:
        raise ValueError("short Ole10Native")
    total = struct.unpack_from("<I", data)[0]
    end = min(4 + total, len(data))
    try:
        if struct.unpack_from("<H", data, 4)[0] != 2:
            raise ValueError("no package header")
        label, pos = _cstr(data, 6)
        src, pos = _cstr(data, pos)
        pos += 4  # unknown (0x00030000)
        tlen = struct.unpack_from("<I", data, pos)[0]
        tmp, _ = _cstr(data, pos + 4, max(tlen, 1) + 1)
        pos += 4 + tlen
        size = struct.unpack_from("<I", data, pos)[0]
        pos += 4
        return NativePackage(
            label or None, src or None, tmp or None, pos, max(0, min(size, len(data) - pos))
        )
    except (ValueError, struct.error):
        return NativePackage(None, None, None, 4, max(0, end - 4))


@dataclass(frozen=True, slots=True)
class Ole1Object:
    r"""OLE1 object header from RTF ``\\objdata``."""

    format_id: int
    class_name: str
    native_offset: int
    native_size: int


def parse_ole1(data: bytes) -> Ole1Object:
    """Parse an OLE1 ``ObjectHeader`` (+ topic/item names and native size).

    Raises:
        ValueError: Not an OLE1 object.
    """
    if len(data) < 12:
        raise ValueError("short OLE1")
    _ver, fmt, clen = struct.unpack_from("<III", data)
    if fmt not in (1, 2, 5) or clen > 1024:
        raise ValueError("not OLE1")
    pos = 12
    cls = decode(data[pos : pos + clen].rstrip(b"\x00"), "cp1252")
    pos += clen
    for _ in range(2):  # topic, item
        (n,) = struct.unpack_from("<I", data, pos)
        pos += 4 + min(n, 4096)
    if fmt != 2:
        return Ole1Object(fmt, cls, pos, 0)
    (size,) = struct.unpack_from("<I", data, pos)
    pos += 4
    return Ole1Object(fmt, cls, pos, max(0, min(size, len(data) - pos)))


def find_moniker_urls(data: bytes, limit: int = 32) -> tuple[list[str], list[tuple[str, str]]]:
    """Return ``(urls, [(moniker_clsid, url)])`` found in ``data`` (UTF-16LE and ASCII)."""
    urls: list[str] = []
    for m in _URL16.finditer(data[: 16 * 1024 * 1024]):
        urls.append(m.group().decode("utf-16-le", "replace"))
        if len(urls) >= limit:
            break
    for m in _URL8.finditer(data[: 16 * 1024 * 1024]):
        if len(urls) >= limit:
            break
        urls.append(decode(m.group()))
    pairs = []
    for raw, clsid in MONIKER_CLSIDS.items():
        if raw in data:
            pairs += [(clsid, u) for u in urls] or [(clsid, "")]
    return list(dict.fromkeys(urls)), pairs


def _prop_value(data: bytes, off: int) -> str | None:
    if off + 8 > len(data):
        return None
    vt, n = struct.unpack_from("<II", data, off)
    if vt == 0x1E:
        return decode(data[off + 8 : off + 8 + min(n, 4096)].split(b"\x00")[0], "cp1252")
    if vt == 0x1F:
        return decode(data[off + 8 : off + 8 + 2 * min(n, 2048)], "utf-16-le").rstrip("\x00")
    if vt == 0x03:
        return str(struct.unpack_from("<i", data, off + 4)[0])
    return None


def parse_property_set(data: bytes, document_summary: bool = False) -> dict[str, str]:
    """Return readable string properties of a property-set stream (first section)."""
    if len(data) < 48 or data[:2] != b"\xfe\xff":
        return {}
    (sec_off,) = struct.unpack_from("<I", data, 44)
    if sec_off + 8 > len(data):
        return {}
    _size, count = struct.unpack_from("<II", data, sec_off)
    names = _DOC_PROPS if document_summary else _PROPS
    out: dict[str, str] = {}
    for i in range(min(count, 256)):
        pos = sec_off + 8 + 8 * i
        if pos + 8 > len(data):
            break
        pid, off = struct.unpack_from("<II", data, pos)
        if pid in names:
            value = _prop_value(data, sec_off + off)
            if value:
                out[names[pid]] = value
    return out


def parse_compobj_progid(data: bytes) -> str | None:
    r"""Return the last length-prefixed ANSI string of ``\\x01CompObj`` (ProgID / class name)."""
    pos = 28
    found: list[str] = []
    for _ in range(3):
        if pos + 4 > len(data):
            break
        (n,) = struct.unpack_from("<I", data, pos)
        if n > 4096 or n == 0xFFFFFFFF:
            break
        text = decode(data[pos + 4 : pos + 4 + n].rstrip(b"\x00"), "cp1252")
        if text:
            found.append(text)
        pos += 4 + n
    return found[-1] if found else None


def _biff_name(body: bytes) -> str | None:
    if len(body) < 15:
        return None
    grbit, _key, cch = struct.unpack_from("<HBB", body)
    raw = body[14:]
    high = raw[0] & 1 if raw else 0
    chars = raw[1 : 1 + cch * (2 if high else 1)]
    if grbit & 0x20 and chars:
        code = chars[0]
        return "_xlnm." + (
            _BUILTIN_NAMES[code] if code < len(_BUILTIN_NAMES) else f"builtin_{code}"
        )
    return decode(chars, "utf-16-le" if high else "latin-1") or None


def parse_biff_globals(data: bytes) -> tuple[list[OfficeSheet], list[str], bool]:
    """Return ``(sheets, defined_names, filepass)`` from a BIFF8 Workbook stream."""
    sheets: list[OfficeSheet] = []
    names: list[str] = []
    filepass = False
    pos = 0
    for _ in range(200_000):
        if pos + 4 > len(data):
            break
        rtype, size = struct.unpack_from("<HH", data, pos)
        body = data[pos + 4 : pos + 4 + size]
        pos += 4 + size
        if rtype == 0x002F:
            filepass = True
        elif rtype == 0x0085 and len(body) >= 8:
            vis, kind, cch, high = body[4] & 3, body[5], body[6], body[7] & 1
            raw = body[8 : 8 + cch * (2 if high else 1)]
            sheets.append(
                OfficeSheet(
                    decode(raw, "utf-16-le" if high else "latin-1"),
                    _SHEET_KIND.get(kind, f"type_{kind}"),
                    _SHEET_STATE.get(vis, "hidden"),
                )
            )
        elif rtype == 0x0018:
            name = _biff_name(body)
            if name:
                names.append(name)
        elif rtype == 0x000A:
            break
    return sheets, names, filepass
