"""Embedded-signature scanning shared by GEN-007 (polyglot) and GEN-009 (embedded PE).

GEN-009 ``suppresses`` GEN-007 on equal evidence (catalog 5.3), so both checks
must render the same observation identically; :func:`embedded_value` is the
single formatter.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Final

from malscope.checks.gen._base import multi_find
from malscope.checks.gen._magic import (
    OLE_MAGIC,
    valid_elf_at,
    valid_lfh_at,
    valid_macho_at,
    valid_pe_at,
)
from malscope.core.context import ByteView, CheckContext
from malscope.core.filetypes import FileType
from malscope.core.modelkeys import ARCHIVE, PDF, PE

__all__ = [
    "SIGNATURES",
    "Signature",
    "embedded_value",
    "excluded_ranges",
    "in_ranges",
    "kind_of_type",
    "scan_signatures",
]


@dataclass(frozen=True, slots=True)
class Signature:
    """A magic needle with an optional header validator."""

    kind: str
    needle: bytes
    validate: Callable[[ByteView, int], bool] | None = None


def _cab_ok(view: ByteView, off: int) -> bool:
    head = view.read(off, 12)
    return len(head) == 12 and head[4:8] == b"\x00\x00\x00\x00" and head[8:12] != b"\x00" * 4


SIGNATURES: Final[tuple[Signature, ...]] = (
    Signature("pe", b"MZ", valid_pe_at),
    Signature("elf", b"\x7fELF", valid_elf_at),
    Signature("macho", b"\xcf\xfa\xed\xfe", valid_macho_at),
    Signature("macho", b"\xce\xfa\xed\xfe", valid_macho_at),
    Signature("zip", b"PK\x03\x04", valid_lfh_at),
    Signature("pdf", b"%PDF-1."),
    Signature("ole", OLE_MAGIC),
    Signature("rar", b"Rar!\x1a\x07"),
    Signature("7z", b"7z\xbc\xaf\x27\x1c"),
    Signature("cab", b"MSCF", _cab_ok),
    Signature("rtf", b"{\\rtf"),
    Signature("hta", b"<hta:application"),
    Signature("hta", b"<HTA:APPLICATION"),
)

_ZIP_LIKE: Final = frozenset({FileType.ZIP, FileType.OOXML, FileType.APK, FileType.JAR})
#: Primary types whose own markup carries ``<hta:application>`` (ANL-09).
_HTA_HOSTS: Final = frozenset({FileType.HTA, FileType.HTML})
_OLE_LIKE: Final = frozenset({FileType.OLE_OFFICE, FileType.MSI})
_PE_LIKE: Final = frozenset({FileType.PE_EXE, FileType.PE_DLL, FileType.PE_DRIVER, FileType.DOTNET})


def embedded_value(kind: str, offset: int) -> str:
    """Canonical evidence value for an embedded signature."""
    return f"{kind} signature at offset 0x{offset:x}"


def kind_of_type(t: FileType) -> str:
    """Map a real type to the coarse signature kind used in evidence."""
    if t in _PE_LIKE:
        return "pe"
    if t in _ZIP_LIKE:
        return "zip"
    if t in _OLE_LIKE:
        return "ole"
    return t.value


def in_ranges(off: int, ranges: list[tuple[int, int]]) -> bool:
    """Return True if ``off`` lies in any half-open ``[start, end)`` range."""
    return any(start <= off < end for start, end in ranges)


def _zip_member_range(data: ByteView, lfh: int, compressed: int) -> tuple[int, int]:
    """Bytes a ZIP member really occupies: LFH + name + extra + compressed data (SECBUG-08).

    No fixed slack is added: a PE hidden right after a member (or in a gap
    between members) must stay visible to GEN-007/009.
    """
    head = data.read(lfh, 30)
    if len(head) < 30 or head[:4] != b"PK\x03\x04":
        return (lfh, lfh + 30)
    nlen = int.from_bytes(head[26:28], "little")
    xlen = int.from_bytes(head[28:30], "little")
    return (lfh, min(lfh + 30 + nlen + xlen + max(compressed, 0), data.size))


def _container_ranges(ctx: CheckContext, include_pe_overlay: bool) -> list[tuple[int, int]]:
    real = ctx.real_type
    ranges: list[tuple[int, int]] = []
    if real in _PE_LIKE:
        pe = ctx.try_model(PE)
        if pe is not None:
            ranges.extend((r.offset, r.offset + r.size) for r in pe.resources)
            if include_pe_overlay and pe.overlay_offset is not None:
                ranges.append((pe.overlay_offset, pe.overlay_offset + pe.overlay_size))
    elif real in _ZIP_LIKE:
        listing = ctx.try_model(ARCHIVE)
        entries = listing.entries if listing is not None else ()
        ranges.extend(
            _zip_member_range(ctx.data, e.header_offset, e.compressed_size)
            for e in entries
            if e.header_offset is not None
        )
    elif real is FileType.PDF:
        pdf = ctx.try_model(PDF)
        objects = pdf.objects if pdf is not None else ()
        ranges.extend(
            (o.stream_offset, o.stream_offset + o.stream_length)
            for o in objects
            if o.stream_offset is not None
        )
    return ranges


def excluded_ranges(
    ctx: CheckContext, *, include_pe_overlay: bool = False
) -> list[tuple[int, int]]:
    """Ranges that belong to normal container parts (already extracted as children).

    A child covers the bytes it occupies in the container (``Location.length``:
    LFH + compressed data for ZIP, the extent for ISO), never its decompressed
    size, which would hide data in the gaps between members (SECBUG-08).
    """
    ranges: list[tuple[int, int]] = []
    for child in ctx.children:
        loc = child.extraction.location
        if loc.offset is not None:
            length = loc.length if loc.length is not None else child.size
            ranges.append((loc.offset, loc.offset + max(length, 1)))
    return ranges + _container_ranges(ctx, include_pe_overlay)


def scan_signatures(
    ctx: CheckContext,
    signatures: tuple[Signature, ...] = SIGNATURES,
    *,
    exclude: list[tuple[int, int]] | None = None,
    max_hits: int = 64,
) -> list[tuple[str, int]]:
    """Return validated ``(kind, offset)`` pairs at offset > 0, sorted by offset."""
    ranges = exclude if exclude is not None else excluded_ranges(ctx)
    real = ctx.real_type
    needles = tuple(dict.fromkeys(s.needle for s in signatures))
    found = multi_find(ctx.data, needles, budget=ctx.budget, max_hits=max_hits * 64)
    out: dict[int, str] = {}
    for sig in signatures:
        if sig.kind == "zip" and real in _ZIP_LIKE:
            continue
        if sig.kind == "ole" and real in _OLE_LIKE:
            continue
        if sig.kind == "hta" and real in _HTA_HOSTS:
            continue  # an HTA's own <hta:application> tag is never at offset 0 (ANL-09)
        kept = 0
        for off in found.get(sig.needle, ()):
            if off == 0 or off in out or in_ranges(off, ranges):
                continue
            if sig.kind == "pdf" and real is FileType.PDF and off <= 1024:
                continue
            if sig.validate is not None and not sig.validate(ctx.data, off):
                continue
            out[off] = sig.kind
            kept += 1
            if kept >= max_hits:
                break
    return sorted(((k, o) for o, k in out.items()), key=lambda x: x[1])
