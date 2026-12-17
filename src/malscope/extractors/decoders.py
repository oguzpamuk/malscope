"""Pure data transforms used by ``encoded_blobs`` (SEC-33: never evaluate code).

Every function is bounded (input checked against the budget before decoding)
and returns ``None`` when the input is not of the expected encoding.
"""

from __future__ import annotations

import re
import zlib

from malscope.core.errors import BudgetExceeded
from malscope.safety.bounded_io import (
    b64decode_bounded,
    collect,
    gunzip_bounded,
    hex_decode_bounded,
    inflate_all,
)
from malscope.safety.limits import Budget

__all__ = [
    "KNOWN_MAGICS",
    "decode_base64",
    "decode_hex",
    "maybe_decompress",
    "printable_ratio",
    "utf16_text",
    "xor_byte",
]

KNOWN_MAGICS: tuple[bytes, ...] = (
    b"MZ",
    b"\x7fELF",
    b"PK\x03\x04",
    b"%PDF",
    b"\xd0\xcf\x11\xe0",
    b"Rar!",
    b"7z\xbc\xaf",
    b"{\\rt",
    b"\x1f\x8b",
    b"MSCF",
    b"\x89PNG",
    b"<html",
    b"<?xml",
)
_UTF16 = re.compile(rb"^(?:[\x09\x0a\x0d\x20-\x7e]\x00){8,}")


def decode_base64(text: bytes, budget: Budget, max_out: int) -> bytes | None:
    """Base64 decode or ``None``."""
    try:
        return b64decode_bounded(text, budget, max_out=max_out)
    except ValueError:
        return None


def decode_hex(text: bytes, budget: Budget, max_out: int) -> bytes | None:
    """Hex decode or ``None``."""
    try:
        return hex_decode_bounded(text, budget, max_out=max_out)
    except ValueError:
        return None


def maybe_decompress(data: bytes, budget: Budget, max_out: int) -> tuple[bytes, str] | None:
    """Gzip / zlib decompression when the magic matches; ``(output, step)`` or ``None``."""
    try:
        if data[:2] == b"\x1f\x8b":
            return collect(gunzip_bounded(data, budget, max_out=max_out)), "gzip"
        if data[:1] == b"\x78" and data[1:2] in (b"\x01", b"\x5e", b"\x9c", b"\xda"):
            return inflate_all(data, budget, max_out=max_out), "zlib"
    except BudgetExceeded:
        raise
    except zlib.error:
        return None
    return None


def utf16_text(data: bytes) -> str | None:
    """UTF-16LE text (PowerShell ``-enc``) if the data looks like it."""
    if _UTF16.match(data[:64]):
        return data.decode("utf-16-le", "replace")
    return None


def printable_ratio(data: bytes) -> float:
    """Fraction of printable ASCII / whitespace bytes in the first 4 KB."""
    head = data[:4096]
    if not head:
        return 0.0
    return sum(1 for b in head if 32 <= b < 127 or b in (9, 10, 13)) / len(head)


def xor_byte(data: bytes, key: int) -> bytes:
    """Single-byte XOR (pure)."""
    return bytes(b ^ key for b in data)
