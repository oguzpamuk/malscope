r"""RTF fixture builder with OLE1 ``\objdata`` objects (stdlib only).

Public API::

    RtfObjectSpec
    make_ole1(class_name, native, *, format_id=2) -> bytes
    make_rtf(*, body="malscope test", objects=(), template=None, header="{\\rtf1",
             fldinst=None, deep_groups=0, bin_data=None) -> bytes
    URL_MONIKER_CLSID, EQUATION3_CLSID
"""

from __future__ import annotations

import binascii
import struct
from collections.abc import Sequence
from dataclasses import dataclass

URL_MONIKER_CLSID = bytes.fromhex("e0c9ea79f9bace118c8200aa004ba90b")
EQUATION3_CLSID = bytes.fromhex("02ce020000000000c000000000000046")


def _lpstr(text: str) -> bytes:
    raw = text.encode("cp1252", "replace") + b"\x00"
    return struct.pack("<I", len(raw)) + raw


def make_ole1(class_name: str, native: bytes, *, format_id: int = 2) -> bytes:
    """OLE1 ``EmbeddedObject``: header, class/topic/item names, native data."""
    return (
        struct.pack("<II", 0x00000501, format_id)
        + _lpstr(class_name)
        + _lpstr("")
        + _lpstr("")
        + struct.pack("<I", len(native))
        + native
    )


@dataclass(frozen=True)
class RtfObjectSpec:
    r"""One ``{\object ...}`` group.

    Attributes:
        objclass: ``\*\objclass`` value (``Equation.3``, ``Package``, ``OLE2Link``).
        native: OLE1 native data (``make_ole1`` is applied automatically).
        objupdate: emit ``\objupdate``.
        objtype: ``objemb`` / ``objlink`` / ``objautlink`` / ``objocx``.
        hex_noise: interleave ``\par`` and spaces between hex digits (RTF-004).
        size: ``(\objw, \objh)``.
    """

    objclass: str = "Equation.3"
    native: bytes = b"\x00" * 32
    objupdate: bool = True
    objtype: str = "objemb"
    hex_noise: bool = False
    size: tuple[int, int] | None = None


def _hex(data: bytes, noise: bool) -> str:
    text = binascii.hexlify(data).decode()
    if not noise:
        return "\n".join(text[i : i + 64] for i in range(0, len(text), 64))
    return "".join(
        text[i : i + 2] + ("\\par " if i % 8 == 0 else " ") for i in range(0, len(text), 2)
    )


def make_rtf(
    *,
    body: str = "malscope test",
    objects: Sequence[RtfObjectSpec] = (),
    template: str | None = None,
    header: str = "{\\rtf1",
    fldinst: str | None = None,
    deep_groups: int = 0,
    bin_data: bytes | None = None,
    trailing: bytes = b"",
) -> bytes:
    """Build an RTF document (``deep_groups`` nests that many ``{`` for ST-16)."""
    parts = [header + "\\ansi\\deff0"]
    if template:
        parts.append("{\\*\\template " + template + "}")
    parts.append("{\\fonttbl{\\f0 Arial;}}")
    parts.append(body)
    if fldinst:
        parts.append("{\\field{\\*\\fldinst " + fldinst + "}{\\fldrslt x}}")
    for obj in objects:
        size = f"\\objw{obj.size[0]}\\objh{obj.size[1]}" if obj.size else ""
        upd = "\\objupdate" if obj.objupdate else ""
        data = make_ole1(obj.objclass, obj.native)
        parts.append(
            f"{{\\object\\{obj.objtype}{upd}{size}{{\\*\\objclass {obj.objclass}}}"
            f"{{\\*\\objdata {_hex(data, obj.hex_noise)}}}}}"
        )
    if bin_data is not None:
        parts.append("{\\*\\bin" + str(len(bin_data)) + " ")
    text = "\n".join(parts)
    out = text.encode("latin-1")
    if bin_data is not None:
        out += bin_data + b"}"
    out += b"{" * deep_groups + b"}" * deep_groups
    return out + b"}" + trailing
