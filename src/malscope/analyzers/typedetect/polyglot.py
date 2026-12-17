"""Embedded-format scan at offset > 0 (FR-09, GEN-007/009 input).

Scans in 4 MB windows (with overlap) over at most ``max_scan`` bytes, validates
MZ/PE, ELF and ZIP local headers structurally, and caps hits per signature.
"""

from __future__ import annotations

import struct

from malscope.analyzers.typedetect.magic import EMBEDDED_SCAN
from malscope.core.context import ByteView
from malscope.core.filetypes import FileType
from malscope.core.models import SecondaryType
from malscope.safety.limits import Budget

__all__ = ["scan_embedded", "valid_pe_at"]

_WINDOW = 4 * 1024 * 1024
_OVERLAP = 64
_PER_SIG = 16
_TOTAL = 64


def valid_pe_at(data: ByteView, off: int) -> bool:
    r"""``MZ`` at ``off`` with ``e_lfanew`` in 0x40..0x400 pointing at ``PE\\0\\0``."""
    hdr = data.read(off, 0x40)
    if len(hdr) < 0x40 or hdr[:2] != b"MZ":
        return False
    (lfanew,) = struct.unpack_from("<I", hdr, 0x3C)
    return 0x40 <= lfanew <= 0x400 and data.read(off + lfanew, 4) == b"PE\x00\x00"


def _valid(sig: str, data: ByteView, off: int) -> bool:
    if sig == "mz":
        return valid_pe_at(data, off)
    if sig == "elf":
        ident = data.read(off, 7)
        return len(ident) == 7 and ident[4] in (1, 2) and ident[5] in (1, 2) and ident[6] == 1
    if sig == "zip":
        hdr = data.read(off, 30)
        if len(hdr) < 30:
            return False
        version = int(struct.unpack_from("<H", hdr, 4)[0])
        nlen = int(struct.unpack_from("<H", hdr, 26)[0])
        return version <= 63 and 0 < nlen <= 1024
    return True


def scan_embedded(
    data: ByteView,
    primary: FileType,
    budget: Budget,
    *,
    max_scan: int = 512 * 1024 * 1024,
) -> tuple[SecondaryType, ...]:
    """Return validated signatures found at offset > 0 (excluding the primary's own magic)."""
    hits: list[SecondaryType] = []
    counts: dict[str, int] = {}
    limit = min(data.size, max_scan)
    for pos in range(0, limit, _WINDOW):
        budget.check()
        chunk = data.read(pos, min(_WINDOW + _OVERLAP, limit - pos))
        for sig, magic, ftype in EMBEDDED_SCAN:
            if ftype is primary or (primary is FileType.OOXML and ftype is FileType.ZIP):
                continue
            idx = chunk.find(magic, 1 if pos == 0 else 0)
            while idx >= 0 and counts.get(sig, 0) < _PER_SIG and len(hits) < _TOTAL:
                off = pos + idx
                if idx < _WINDOW and _valid(sig, data, off):
                    hits.append(SecondaryType(type=ftype, offset=off))
                    counts[sig] = counts.get(sig, 0) + 1
                idx = chunk.find(magic, idx + 1)
    return tuple(sorted(set(hits), key=lambda h: (h.offset, h.type.value)))
