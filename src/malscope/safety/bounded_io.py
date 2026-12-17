"""Bounded decompression and decoding primitives (SEC-11, SEC-12, owner WP-2).

Every function here:

* produces output in chunks and calls ``budget.consume(len(chunk))`` for each
  (root-wide unpacked-byte budget + deadline);
* enforces a per-output cap (``max_out``) and raises
  :class:`~malscope.core.errors.BudgetExceeded` with the given ``limit`` name;
* never trusts declared sizes: ratios are measured on bytes actually consumed
  and produced (SEC-12).

Raw ``zlib.decompress`` / ``gzip.decompress`` / ``bz2.decompress`` /
``lzma.decompress`` are banned elsewhere (ruff TID251); use these helpers.
"""

from __future__ import annotations

import base64
import binascii
import bz2
import lzma
import re
import warnings
import zlib
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass
from typing import IO, Protocol

from malscope.core.enums import LimitName
from malscope.core.errors import BudgetExceeded
from malscope.safety.limits import Budget, Limits

__all__ = [
    "DEFAULT_CHUNK",
    "RatioGuard",
    "ascii85_decode_bounded",
    "asciihex_decode_bounded",
    "b64decode_bounded",
    "bz2_bounded",
    "collect",
    "gunzip_bounded",
    "hex_decode_bounded",
    "inflate_all",
    "inflate_bounded",
    "lzma_bounded",
    "read_stream_bounded",
    "stream_zip_entry",
]

DEFAULT_CHUNK = 1 << 16
_LZMA_MEMLIMIT = 256 * 1024 * 1024
_WS = re.compile(rb"\s+")


@dataclass(slots=True)
class RatioGuard:
    """Streaming compression-ratio check (SEC-12; PRD NFR-03 ``> 100:1 and > 10 MB``).

    Attributes:
        max_ratio: Maximum ``produced / consumed``.
        min_size: Ratio only matters once ``produced`` exceeds this many bytes.
    """

    max_ratio: int
    min_size: int
    consumed: int = 0
    produced: int = 0

    @classmethod
    def from_limits(cls, limits: Limits) -> RatioGuard:
        """Build a guard from the effective limits."""
        return cls(limits.max_compression_ratio, limits.compression_ratio_min_size)

    def update(self, consumed: int, produced: int) -> None:
        """Record progress; raise ``BudgetExceeded(COMPRESSION_RATIO)`` on a bomb."""
        self.consumed = max(self.consumed, consumed)
        self.produced += produced
        if self.produced > self.min_size and self.produced > self.max_ratio * max(self.consumed, 1):
            raise BudgetExceeded(
                LimitName.COMPRESSION_RATIO,
                f"ratio>{self.max_ratio} produced={self.produced} consumed={self.consumed}",
            )


def _emit(out: bytes, produced: int, max_out: int, budget: Budget, limit: LimitName) -> int:
    produced += len(out)
    if produced > max_out:
        raise BudgetExceeded(limit, f"output>{max_out}")
    budget.consume(len(out))
    return produced


def inflate_bounded(
    src: Iterable[bytes],
    budget: Budget,
    *,
    max_out: int,
    wbits: int = 15,
    chunk: int = DEFAULT_CHUNK,
    limit: LimitName = LimitName.ENTRY_SIZE,
    ratio: RatioGuard | None = None,
) -> Iterator[bytes]:
    """Yield the zlib/deflate/gzip decompression of ``src`` in bounded chunks.

    Args:
        src: Compressed input chunks.
        budget: Root budget (``consume`` per produced chunk).
        max_out: Hard cap on total output for this stream.
        wbits: ``15`` zlib, ``-15`` raw deflate, ``31`` gzip (single member).
        chunk: Maximum size of each produced chunk.
        limit: Limit name reported when ``max_out`` is exceeded.
        ratio: Optional streaming ratio guard.
    """
    d = zlib.decompressobj(wbits)
    produced = 0
    consumed = 0
    for comp in src:
        consumed += len(comp)
        buf = comp
        while True:
            out = d.decompress(buf, chunk)
            buf = d.unconsumed_tail
            if out:
                produced = _emit(out, produced, max_out, budget, limit)
                if ratio is not None:
                    ratio.update(consumed - len(buf), len(out))
                yield out
            if d.eof or (not buf and not out):
                break
        if d.eof:
            return
        budget.check()


def collect(chunks: Iterable[bytes]) -> bytes:
    """Join produced chunks (callers already bounded them)."""
    return b"".join(chunks)


def inflate_all(
    data: bytes | memoryview,
    budget: Budget,
    *,
    max_out: int,
    wbits: int = 15,
    limit: LimitName = LimitName.ENTRY_SIZE,
) -> bytes:
    """Decompress a whole buffer with :func:`inflate_bounded` (fed in 64 KB slices)."""
    mv = memoryview(data)
    src = (bytes(mv[i : i + DEFAULT_CHUNK]) for i in range(0, len(mv), DEFAULT_CHUNK))
    return collect(inflate_bounded(src, budget, max_out=max_out, wbits=wbits, limit=limit))


def gunzip_bounded(
    data: bytes | memoryview,
    budget: Budget,
    *,
    max_out: int,
    max_members: int = 1024,
    ratio: RatioGuard | None = None,
) -> Iterator[bytes]:
    """Yield the decompressed content of a (multi-member) gzip stream (SEC-11)."""
    rest = bytes(data)
    produced = 0
    for _ in range(max_members):
        if rest[:2] != b"\x1f\x8b":
            return
        d = zlib.decompressobj(31)
        pos = 0
        while not d.eof:
            piece = d.unconsumed_tail
            if not piece:
                piece = rest[pos : pos + DEFAULT_CHUNK]
                pos += len(piece)
            out = d.decompress(piece, DEFAULT_CHUNK)
            if out:
                produced = _emit(out, produced, max_out, budget, LimitName.ENTRY_SIZE)
                if ratio is not None:
                    ratio.update(pos, len(out))
                yield out
            elif not piece:
                return  # truncated member
            budget.check()
        rest = d.unused_data + rest[pos:]


def _stream_decomp(
    data: bytes | memoryview,
    budget: Budget,
    decomp: Callable[[bytes, int], bytes],
    is_eof: Callable[[], bool],
    needs_input: Callable[[], bool],
    max_out: int,
) -> Iterator[bytes]:
    mv = memoryview(data)
    produced = 0
    pos = 0
    while not is_eof():
        if needs_input():
            if pos >= len(mv):
                return
            piece = bytes(mv[pos : pos + DEFAULT_CHUNK])
            pos += len(piece)
        else:
            piece = b""
        out = decomp(piece, DEFAULT_CHUNK)
        if out:
            produced = _emit(out, produced, max_out, budget, LimitName.ENTRY_SIZE)
            yield out
        budget.check()


def bz2_bounded(data: bytes | memoryview, budget: Budget, *, max_out: int) -> Iterator[bytes]:
    """Yield bzip2-decompressed chunks (``BZ2Decompressor`` with ``max_length``)."""
    d = bz2.BZ2Decompressor()
    return _stream_decomp(data, budget, d.decompress, lambda: d.eof, lambda: d.needs_input, max_out)


def lzma_bounded(
    data: bytes | memoryview, budget: Budget, *, max_out: int, memlimit: int = _LZMA_MEMLIMIT
) -> Iterator[bytes]:
    """Yield xz/lzma-decompressed chunks; ``memlimit`` caps the dictionary (SEC-11)."""
    try:
        d = lzma.LZMADecompressor(memlimit=memlimit)
    except lzma.LZMAError as exc:  # pragma: no cover - construction never fails in practice
        raise BudgetExceeded(LimitName.MEMORY, "lzma") from exc

    def step(piece: bytes, n: int) -> bytes:
        try:
            return d.decompress(piece, n)
        except lzma.LZMAError as exc:
            if "limit" in str(exc).lower():
                raise BudgetExceeded(LimitName.MEMORY, "lzma memlimit") from exc
            raise

    return _stream_decomp(data, budget, step, lambda: d.eof, lambda: d.needs_input, max_out)


class _Readable(Protocol):
    def read(self, n: int = -1, /) -> bytes: ...


def read_stream_bounded(
    fileobj: _Readable | IO[bytes],
    budget: Budget,
    *,
    max_out: int,
    chunk: int = DEFAULT_CHUNK,
    limit: LimitName = LimitName.ENTRY_SIZE,
    consumed: Callable[[], int] | None = None,
    ratio: RatioGuard | None = None,
) -> Iterator[bytes]:
    """Yield ``fileobj.read(chunk)`` pieces with budget, size and ratio accounting.

    ``consumed`` optionally reports compressed bytes consumed so far (for the
    ratio guard); without it the ratio is not evaluated.
    """
    produced = 0
    while True:
        piece = fileobj.read(chunk)
        if not piece:
            return
        produced = _emit(piece, produced, max_out, budget, limit)
        if ratio is not None and consumed is not None:
            ratio.update(consumed(), len(piece))
        yield piece


def stream_zip_entry(
    zf: object,
    info: object,
    budget: Budget,
    limits: Limits,
    *,
    pwd: bytes | None = None,
    max_out: int | None = None,
) -> Iterator[bytes]:
    """Stream one ``zipfile`` entry with ratio check on actually consumed bytes (SEC-12).

    Args:
        zf: An open ``zipfile.ZipFile``.
        info: Its ``ZipInfo``.
        budget: Root budget.
        limits: Effective limits (ratio, min size, entry size).
        pwd: Optional password from the configured list.
        max_out: Override of ``limits.max_entry_size``.
    """
    import zipfile

    if not isinstance(zf, zipfile.ZipFile) or not isinstance(info, zipfile.ZipInfo):
        raise TypeError("stream_zip_entry needs ZipFile and ZipInfo")
    guard = RatioGuard.from_limits(limits)
    cap = limits.max_entry_size if max_out is None else max_out
    with warnings.catch_warnings():
        warnings.simplefilter("error", UserWarning)
        try:
            fh = zf.open(info, "r", pwd=pwd)
        except UserWarning as exc:  # CPython overlap detection: "possible zip bomb"
            raise BudgetExceeded(LimitName.COMPRESSION_RATIO, "overlapping entry") from exc
    with fh:

        def consumed() -> int:
            left = getattr(fh, "_compress_left", None)
            return info.compress_size - left if isinstance(left, int) else info.compress_size

        yield from read_stream_bounded(
            fh, budget, max_out=cap, consumed=consumed, ratio=guard, limit=LimitName.ENTRY_SIZE
        )


def _check_input(n_in: int, factor_num: int, factor_den: int, budget: Budget, max_out: int) -> None:
    expected = n_in * factor_num // factor_den
    if expected > max_out:
        raise BudgetExceeded(LimitName.ENTRY_SIZE, f"decoded>{max_out}")
    remaining = budget.limits.max_total_unpacked_bytes - budget.unpacked_bytes
    if expected > remaining:
        raise BudgetExceeded(LimitName.TOTAL_UNPACKED_BYTES, "decode would exceed budget")


def _as_bytes(text: bytes | str) -> bytes:
    return text.encode("latin-1", "replace") if isinstance(text, str) else bytes(text)


def b64decode_bounded(text: bytes | str, budget: Budget, *, max_out: int) -> bytes:
    """Decode base64 (whitespace tolerant, padding repaired); size checked first (SEC-11).

    Raises:
        ValueError: If the input is not base64.
    """
    raw = _WS.sub(b"", _as_bytes(text))
    _check_input(len(raw), 3, 4, budget, max_out)
    raw += b"=" * (-len(raw) % 4)
    try:
        out = base64.b64decode(raw, validate=True)
    except binascii.Error as exc:
        raise ValueError("not base64") from exc
    budget.consume(len(out))
    return out


def hex_decode_bounded(text: bytes | str, budget: Budget, *, max_out: int) -> bytes:
    """Decode a hex string (whitespace tolerant).

    Raises:
        ValueError: If the input is not hex.
    """
    raw = _WS.sub(b"", _as_bytes(text))
    _check_input(len(raw), 1, 2, budget, max_out)
    try:
        out = binascii.unhexlify(raw)
    except binascii.Error as exc:
        raise ValueError("not hex") from exc
    budget.consume(len(out))
    return out


def asciihex_decode_bounded(data: bytes, budget: Budget, *, max_out: int) -> bytes:
    """PDF ``ASCIIHexDecode``: ignores whitespace, stops at ``>``, pads an odd digit."""
    end = data.find(b">")
    raw = _WS.sub(b"", data if end < 0 else data[:end])
    if len(raw) % 2:
        raw += b"0"
    return hex_decode_bounded(raw, budget, max_out=max_out)


def ascii85_decode_bounded(data: bytes, budget: Budget, *, max_out: int) -> bytes:
    """PDF ``ASCII85Decode`` (``z`` shorthand, ``~>`` terminator).

    Raises:
        ValueError: If the input is not valid ASCII85.
    """
    end = data.find(b"~>")
    raw = _WS.sub(b"", data if end < 0 else data[:end])
    if raw.startswith(b"<~"):
        raw = raw[2:]
    _check_input(len(raw) + raw.count(b"z") * 4, 4, 1, budget, max_out * 4)
    try:
        out = base64.a85decode(raw)
    except ValueError as exc:
        raise ValueError("not ascii85") from exc
    if len(out) > max_out:
        raise BudgetExceeded(LimitName.PDF_STREAM_OUTPUT, f"output>{max_out}")
    budget.consume(len(out))
    return out
