"""End-of-format locators for GEN-008 (trailing data).

Each locator returns the offset right after the last byte that belongs to the
format, or ``None`` when the end cannot be determined. Locators only follow
length fields and markers with bounded loops (``budget.check()`` per step
batch); they never decode content, except gzip where the deflate stream must
be followed to find the member end (bounded by the budget).
"""

from __future__ import annotations

import re
import struct
import zlib
from collections.abc import Callable
from typing import Final

from malscope.core.context import ByteView
from malscope.core.filetypes import FileType
from malscope.safety.limits import Budget

__all__ = ["format_end"]

_MAX_STEPS: Final = 1_000_000
#: RTF brace tokens; escaped ``\\{`` / ``\\}`` / ``\\\\`` pairs are skipped.
_RTF_TOKEN: Final = re.compile(rb"\\[{}\\]|[{}]")


def _png_end(view: ByteView, budget: Budget) -> int | None:
    if view.read(0, 8) != b"\x89PNG\r\n\x1a\n":
        return None
    pos = 8
    for step in range(_MAX_STEPS):
        if step % 1024 == 0:
            budget.check()
        head = view.read(pos, 8)
        if len(head) < 8:
            return None
        length = struct.unpack(">I", head[:4])[0]
        end = pos + 12 + length
        if head[4:8] == b"IEND":
            return end if end <= view.size else None
        if end > view.size:
            return None
        pos = end
    return None


def _jpeg_end(view: ByteView, budget: Budget) -> int | None:
    if view.read(0, 2) != b"\xff\xd8":
        return None
    pos = 2
    for step in range(_MAX_STEPS):
        if step % 1024 == 0:
            budget.check()
        marker = view.read(pos, 2)
        if len(marker) < 2 or marker[0] != 0xFF:
            return None
        code = marker[1]
        if code == 0xD9:
            return pos + 2
        if code == 0xFF:
            pos += 1
            continue
        if code in (0x01, *range(0xD0, 0xD8)):
            pos += 2
            continue
        length = struct.unpack(">H", view.read(pos + 2, 2) or b"\x00\x00")[0]
        pos += 2 + length
        if code == 0xDA:
            nxt = _scan_entropy_coded(view, pos, budget)
            if nxt is None:
                return None
            pos = nxt
    return None


def _scan_entropy_coded(view: ByteView, pos: int, budget: Budget) -> int | None:
    """Return the offset of the next real marker after entropy-coded data."""
    chunk_size = 1 << 20
    while pos < view.size:
        budget.check()
        chunk = view.read(pos, chunk_size + 1)
        idx = chunk.find(b"\xff")
        while 0 <= idx < len(chunk) - 1:
            nxt = chunk[idx + 1]
            if nxt != 0x00 and not 0xD0 <= nxt <= 0xD7 and nxt != 0xFF:
                return pos + idx
            idx = chunk.find(b"\xff", idx + 1)
        pos += max(1, len(chunk) - 1)
    return None


def _gif_block(view: ByteView, pos: int) -> int:
    """Return the offset after the block at ``pos``; -1 on error, -2 at the trailer."""
    intro = view.read(pos, 1)
    if intro == b"\x3b":
        return -2
    if intro == b"\x21":
        return _gif_sub_blocks(view, pos + 2)
    if intro == b"\x2c":
        desc = view.read(pos, 10)
        if len(desc) < 10:
            return -1
        pos += 10
        if desc[9] & 0x80:
            pos += 3 * (2 << (desc[9] & 7))
        return _gif_sub_blocks(view, pos + 1)
    return -1


def _gif_end(view: ByteView, budget: Budget) -> int | None:
    head = view.read(0, 13)
    if len(head) < 13 or head[:6] not in (b"GIF87a", b"GIF89a"):
        return None
    pos = 13
    if head[10] & 0x80:
        pos += 3 * (2 << (head[10] & 7))
    for step in range(_MAX_STEPS):
        if step % 1024 == 0:
            budget.check()
        nxt = _gif_block(view, pos)
        if nxt == -2:
            return pos + 1
        if nxt < 0:
            return None
        pos = nxt
    return None


def _gif_sub_blocks(view: ByteView, pos: int) -> int:
    for _ in range(_MAX_STEPS):
        size = view.read(pos, 1)
        if not size:
            return -1
        pos += 1 + size[0]
        if size[0] == 0:
            return pos
    return -1


def _pdf_end(view: ByteView, budget: Budget) -> int | None:
    tail = view.tail(min(view.size, 1 << 20))
    idx = tail.rfind(b"%%EOF")
    if idx < 0:
        return None
    end = view.size - len(tail) + idx + 5
    rest = view.read(end, 2048)
    # Up to 2 KB of whitespace/NUL after %%EOF belongs to the format (catalog).
    if len(rest) == view.size - end and not rest.strip(b" \t\r\n\x00\x0c"):
        return view.size
    return end


def _zip_end(view: ByteView, budget: Budget) -> int | None:
    tail_len = min(view.size, 65_557)
    tail = view.tail(tail_len)
    idx = tail.rfind(b"PK\x05\x06")
    if idx < 0 or idx + 22 > len(tail):
        return None
    comment_len = int(struct.unpack("<H", tail[idx + 20 : idx + 22])[0])
    return view.size - tail_len + idx + 22 + comment_len


def _gzip_end(view: ByteView, budget: Budget) -> int | None:
    pos = 0
    while view.read(pos, 2) == b"\x1f\x8b":
        end = _gzip_member_end(view, pos, budget)
        if end is None:
            return None
        pos = end
    return pos or None


def _gzip_member_end(view: ByteView, start: int, budget: Budget) -> int | None:
    head = view.read(start, 10)
    if len(head) < 10 or head[2] != 8:
        return None
    flags = head[3]
    pos = start + 10
    if flags & 4:
        xlen = struct.unpack("<H", view.read(pos, 2) or b"\x00\x00")[0]
        pos += 2 + xlen
    for bit in (8, 16):
        if flags & bit:
            nul = view.find(b"\x00", pos, pos + 65_536)
            if nul < 0:
                return None
            pos = nul + 1
    if flags & 2:
        pos += 2
    inflater = zlib.decompressobj(-15)
    chunk = 1 << 20
    while pos < view.size:
        budget.check()
        data = view.read(pos, chunk)
        # Output is discarded; max_length keeps memory bounded per call.
        inflater.decompress(data, 1 << 20)
        while inflater.unconsumed_tail and not inflater.eof:
            budget.check()
            inflater.decompress(inflater.unconsumed_tail, 1 << 20)
        if inflater.eof:
            return pos + len(data) - len(inflater.unused_data) + 8
        pos += len(data)
    return None


def _rtf_end(view: ByteView, budget: Budget) -> int | None:
    if view.read(0, 4) != b"{\\rt":
        return None
    depth = 0
    pos = 0
    chunk_size = 1 << 20
    while pos < view.size:
        budget.check()
        chunk = view.read(pos, chunk_size + 1)
        limit = min(len(chunk), chunk_size)
        consumed = limit
        for m in _RTF_TOKEN.finditer(chunk, 0, len(chunk)):
            if m.start() >= limit:
                break
            tok = m.group(0)
            if tok == b"{":
                depth += 1
            elif tok == b"}":
                depth -= 1
                if depth == 0:
                    return pos + m.end()
            consumed = max(consumed, m.end())
        pos += consumed
    return None


def _7z_end(view: ByteView, budget: Budget) -> int | None:
    head = view.read(0, 32)
    if len(head) < 32 or head[:6] != b"7z\xbc\xaf\x27\x1c":
        return None
    next_off, next_size = struct.unpack("<QQ", head[12:28])
    end = 32 + next_off + next_size
    return end if end <= view.size else None


def _rar_end(view: ByteView, budget: Budget) -> int | None:
    tail = view.tail(min(view.size, 1 << 20))
    base = view.size - len(tail)
    for marker, extra in (
        (b"\x1d\x77\x56\x51\x03\x05\x04\x00", 8),
        (b"\xc4\x3d\x7b\x00\x40\x07\x00", 7),
    ):
        idx = tail.rfind(marker)
        if idx >= 0:
            return base + idx + extra
    return None


_IMAGE_LOCATORS: Final = (_png_end, _jpeg_end, _gif_end)

_LOCATORS: Final[dict[FileType, Callable[[ByteView, Budget], int | None]]] = {
    FileType.PDF: _pdf_end,
    FileType.ZIP: _zip_end,
    FileType.GZIP: _gzip_end,
    FileType.RTF: _rtf_end,
    FileType.SEVEN_Z: _7z_end,
    FileType.RAR: _rar_end,
}


def format_end(real_type: FileType, view: ByteView, budget: Budget) -> int | None:
    """Return the end offset of the primary format or ``None`` if unknown."""
    if real_type is FileType.IMAGE:
        for locate in _IMAGE_LOCATORS:
            end = locate(view, budget)
            if end is not None:
                return end
        return None
    locator = _LOCATORS.get(real_type)
    return locator(view, budget) if locator is not None else None
