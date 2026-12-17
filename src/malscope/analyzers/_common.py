"""Shared helpers for WP-2 parsers: bounded reads, entropy, exception mapping."""

from __future__ import annotations

import math
import struct
import zipfile
import zlib
from collections import Counter
from collections.abc import Iterator
from contextlib import contextmanager

from malscope.core.errors import BudgetExceeded, ModelUnavailable, ParseFailed

__all__ = ["Buf", "clamp", "decode", "entropy", "parse_guard", "utf16z"]


class Buf:
    """Bounds-checked little/big-endian reader over a ``memoryview`` (SEC-14).

    Every accessor raises :class:`ParseFailed` instead of reading past the end.
    """

    __slots__ = ("mv", "name", "size")

    def __init__(self, data: bytes | bytearray | memoryview, name: str) -> None:
        self.mv = memoryview(data).cast("B") if not isinstance(data, memoryview) else data
        self.size = len(self.mv)
        self.name = name

    def _need(self, off: int, n: int) -> None:
        if off < 0 or n < 0 or off + n > self.size:
            raise ParseFailed(self.name, f"truncated at {off}+{n}")

    def unpack(self, fmt: str, off: int) -> tuple[int, ...]:
        """``struct.unpack_from`` with a bounds check."""
        self._need(off, struct.calcsize(fmt))
        return struct.unpack_from(fmt, self.mv, off)

    def u8(self, off: int) -> int:
        """Unsigned byte."""
        self._need(off, 1)
        return int(self.mv[off])

    def u16(self, off: int) -> int:
        """Little-endian u16."""
        return int(self.unpack("<H", off)[0])

    def u32(self, off: int) -> int:
        """Little-endian u32."""
        return int(self.unpack("<I", off)[0])

    def u64(self, off: int) -> int:
        """Little-endian u64."""
        return int(self.unpack("<Q", off)[0])

    def take(self, off: int, n: int) -> bytes:
        """Exactly ``n`` bytes (raises if short)."""
        self._need(off, n)
        return self.mv[off : off + n].tobytes()

    def clamped(self, off: int, n: int) -> bytes:
        """At most ``n`` bytes from ``off`` (empty if out of range)."""
        if off < 0 or off >= self.size or n <= 0:
            return b""
        return self.mv[off : off + min(n, self.size - off)].tobytes()

    def cstr(self, off: int, limit: int = 4096) -> bytes:
        """NUL-terminated byte string (at most ``limit`` bytes)."""
        raw = self.clamped(off, limit)
        end = raw.find(b"\x00")
        return raw if end < 0 else raw[:end]


def clamp(declared: int, offset: int, size: int, limit: int) -> int:
    """``min(declared, remaining, limit)`` with negatives mapped to 0 (SEC-14)."""
    return max(0, min(declared, size - offset, limit))


def decode(raw: bytes, encoding: str = "utf-8") -> str:
    """Decode sample bytes with ``backslashreplace`` (SEC-49)."""
    return raw.decode(encoding, "backslashreplace")


def utf16z(raw: bytes) -> str:
    """Decode UTF-16LE up to the first NUL code unit."""
    for i in range(0, len(raw) - 1, 2):
        if raw[i] == 0 and raw[i + 1] == 0:
            raw = raw[:i]
            break
    return raw.decode("utf-16-le", "backslashreplace")


def entropy(data: bytes | memoryview) -> float:
    """Shannon entropy in bits per byte (0.0 for empty input)."""
    n = len(data)
    if not n:
        return 0.0
    counts = Counter(bytes(data))
    return -sum(c / n * math.log2(c / n) for c in counts.values())


_MAPPED: tuple[type[BaseException], ...] = (
    struct.error,
    IndexError,
    KeyError,
    ValueError,
    UnicodeError,
    OverflowError,
    EOFError,
    RecursionError,
    MemoryError,
    zipfile.BadZipFile,
    zipfile.LargeZipFile,
    NotImplementedError,
    OSError,
    zlib.error,
)


@contextmanager
def parse_guard(model: str) -> Iterator[None]:
    """Map parser exceptions to :class:`ParseFailed` (SEC-15).

    ``BudgetExceeded`` and ``ModelUnavailable`` propagate unchanged; the
    message never contains sample bytes, only the exception type.
    """
    try:
        yield
    except (BudgetExceeded, ModelUnavailable):
        raise
    except _MAPPED as exc:
        raise ParseFailed(model, type(exc).__name__) from exc
