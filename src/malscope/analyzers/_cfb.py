"""Stdlib MS-CFB (OLE2 compound file) reader (ADR-22, SEC-14/15/45).

* Every sector chain is followed with a visited set; a loop in the directory
  chain raises :class:`ParseFailed`, a loop in a stream chain is recorded as a
  defect and the stream is truncated (ST-14).
* Declared sizes are clamped to ``min(declared, chain length, max_bytes)``.
* The directory red-black tree is walked iteratively with a visited set.
* Bytes read from streams are accounted with ``budget.consume``.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass

from malscope.analyzers._common import Buf, decode
from malscope.core.errors import ParseFailed
from malscope.safety.limits import Budget

__all__ = ["CFB_MAGIC", "Cfb", "CfbEntry", "format_clsid"]

CFB_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
_END, _FREE, _FAT, _DIFAT = 0xFFFFFFFE, 0xFFFFFFFF, 0xFFFFFFFD, 0xFFFFFFFC
_NOSTREAM = 0xFFFFFFFF
_MAX_ENTRIES = 100_000


def format_clsid(raw: bytes) -> str | None:
    """Mixed-endian GUID bytes -> ``{XXXXXXXX-...}``; ``None`` for the zero GUID."""
    if len(raw) != 16 or not any(raw):
        return None
    a, b, c = struct.unpack_from("<IHH", raw)
    rest = raw[8:].hex().upper()
    return f"{{{a:08X}-{b:04X}-{c:04X}-{rest[:4]}-{rest[4:]}}}"


@dataclass(slots=True)
class CfbEntry:
    """One directory entry; ``path`` uses ``/`` between storage names."""

    sid: int
    name: str
    kind: int  # 1 storage, 2 stream, 5 root
    clsid: str | None
    start: int
    size: int
    path: str = ""

    @property
    def is_stream(self) -> bool:
        """True for stream entries."""
        return self.kind == 2

    @property
    def is_storage(self) -> bool:
        """True for storages (including the root)."""
        return self.kind in (1, 5)


class Cfb:
    """Parsed compound file. Construct with :meth:`parse`."""

    def __init__(self, buf: Buf, budget: Budget | None, max_stream: int) -> None:
        self.buf = buf
        self.budget = budget
        self.max_stream = max_stream
        self.defects: list[str] = []
        self.entries: list[CfbEntry] = []
        self.major = 3
        self.shift = 9
        self.mini_shift = 6
        self.cutoff = 4096
        self.fat: tuple[int, ...] = ()
        self.minifat: tuple[int, ...] = ()
        self._mini: bytes | None = None
        self.root: CfbEntry | None = None

    # ------------------------------------------------------------------ #
    @classmethod
    def parse(
        cls,
        data: bytes | memoryview,
        *,
        budget: Budget | None = None,
        max_stream: int = 64 * 1024 * 1024,
        name: str = "ole",
    ) -> Cfb:
        """Parse header, FAT, directory and mini FAT.

        Raises:
            ParseFailed: Not a compound file, or a structural loop/truncation.
        """
        self = cls(Buf(data, name), budget, max_stream)
        if self.buf.clamped(0, 8) != CFB_MAGIC:
            raise ParseFailed(name, "not a compound file")
        self._header()
        self._directory()
        return self

    @property
    def sector_size(self) -> int:
        """Regular sector size in bytes."""
        return 1 << self.shift

    def _nsectors(self) -> int:
        return max(0, (self.buf.size - self.sector_size + self.sector_size - 1) // self.sector_size)

    def _header(self) -> None:
        b = self.buf
        self.major, _bo, self.shift, self.mini_shift = b.unpack("<HHHH", 0x1A)
        if self.shift not in (9, 12) or self.mini_shift != 6:
            self.defects.append("unusual_sector_shift")
            if not 7 <= self.shift <= 16:
                raise ParseFailed(b.name, "invalid sector shift")
        nfat, first_dir, _t, cutoff, first_mini, nmini, first_difat, ndifat = b.unpack(
            "<IIIIIIII", 0x2C
        )
        self.cutoff = cutoff if 0 < cutoff <= 0x10000 else 4096
        fat_sectors = [s for s in b.unpack("<109I", 0x4C) if s < _DIFAT][: min(nfat, 109)]
        fat_sectors += self._difat_chain(first_difat, ndifat, nfat - len(fat_sectors))
        self.fat = self._load_table(fat_sectors)
        self._first_dir = first_dir
        mini_chain = self.chain(first_mini, "minifat") if nmini and first_mini < _DIFAT else []
        self.minifat = self._load_table(mini_chain)

    def _difat_chain(self, sector: int, count: int, needed: int) -> list[int]:
        out: list[int] = []
        seen: set[int] = set()
        per = self.sector_size // 4 - 1
        while sector < _DIFAT and needed > 0 and len(seen) < count + 1:
            if sector in seen:
                raise ParseFailed(self.buf.name, "DIFAT loop")
            seen.add(sector)
            vals = struct.unpack_from(f"<{per + 1}I", self._sector(sector))
            out += [v for v in vals[:per] if v < _DIFAT][:needed]
            needed -= per
            sector = vals[per]
        return out

    def _sector(self, sid: int) -> bytes:
        off = (sid + 1) << self.shift
        data = self.buf.clamped(off, self.sector_size)
        if len(data) < self.sector_size:
            if not data:
                raise ParseFailed(self.buf.name, "sector beyond end")
            self.defects.append("truncated_sector")
            data = data.ljust(self.sector_size, b"\x00")
        return data

    def _load_table(self, sectors: list[int]) -> tuple[int, ...]:
        limit = self._nsectors() + 1
        raw = b"".join(self._sector(s) for s in sectors[:limit])
        return struct.unpack(f"<{len(raw) // 4}I", raw)

    def chain(self, start: int, what: str, *, mini: bool = False) -> list[int]:
        """Follow a (mini) FAT chain; loops raise for metadata, truncate for streams."""
        table = self.minifat if mini else self.fat
        out: list[int] = []
        seen: set[int] = set()
        cur = start
        while cur < _DIFAT:
            if cur in seen or cur >= len(table):
                problem = "loop" if cur in seen else "out_of_range"
                if what in ("directory", "minifat"):
                    raise ParseFailed(self.buf.name, f"{what} chain {problem}")
                self.defects.append(f"{'mini' if mini else 'fat'}_{problem}:{what}")
                break
            seen.add(cur)
            out.append(cur)
            cur = table[cur]
        return out

    # ------------------------------------------------------------------ #
    def _directory(self) -> None:
        sectors = self.chain(self._first_dir, "directory")
        raw = b"".join(self._sector(s) for s in sectors)
        count = min(len(raw) // 128, _MAX_ENTRIES)
        flat: list[tuple[CfbEntry, int, int, int]] = []
        for i in range(count):
            rec = raw[i * 128 : (i + 1) * 128]
            nlen, kind = struct.unpack_from("<HB", rec, 64)
            left, right, child = struct.unpack_from("<III", rec, 68)
            start, size = struct.unpack_from("<IQ", rec, 116)
            if self.major == 3:
                size &= 0xFFFFFFFF
            name = decode(rec[: min(nlen, 64)], "utf-16-le").rstrip("\x00") if nlen >= 2 else ""
            entry = CfbEntry(i, name, kind, format_clsid(rec[80:96]), start, size)
            flat.append((entry, left, right, child))
        if not flat or flat[0][0].kind != 5:
            raise ParseFailed(self.buf.name, "missing root entry")
        self.root = flat[0][0]
        self._walk(flat)

    def _walk(self, flat: list[tuple[CfbEntry, int, int, int]]) -> None:
        root = flat[0][0]
        root.path = ""
        self.entries = [root]
        seen = {0}
        stack: list[tuple[int, str]] = [
            (flat[0][3], "")
        ]  # (sid of a node in a sibling tree, parent path)
        while stack:
            sid, parent = stack.pop()
            if sid == _NOSTREAM or sid >= len(flat):
                continue
            if sid in seen:
                self.defects.append("directory_cycle")
                continue
            seen.add(sid)
            entry, left, right, child = flat[sid]
            if entry.kind not in (1, 2):
                continue
            entry.path = f"{parent}/{entry.name}" if parent else entry.name
            self.entries.append(entry)
            stack.extend(((left, parent), (right, parent)))
            if entry.kind == 1:
                stack.append((child, entry.path))
        self.entries.sort(key=lambda e: e.path.lower())

    # ------------------------------------------------------------------ #
    def streams(self) -> list[CfbEntry]:
        """All reachable streams, sorted by path."""
        return [e for e in self.entries if e.is_stream]

    def storages(self) -> list[CfbEntry]:
        """All reachable storages (excluding the root)."""
        return [e for e in self.entries if e.kind == 1]

    def validate_chains(self) -> None:
        """Walk every stream's sector chain (no data read) so loops become defects (ST-14)."""
        for entry in self.streams():
            if entry.size and entry.size >= self.cutoff:
                self.chain(entry.start, entry.path)
            elif entry.size:
                self.chain(entry.start, entry.path, mini=True)

    def find(self, path: str) -> CfbEntry | None:
        """Case-insensitive lookup by ``/``-joined path."""
        low = path.lower()
        return next((e for e in self.entries if e.path.lower() == low), None)

    def _mini_stream(self) -> bytes:
        if self._mini is None:
            if self.root is None:
                raise ParseFailed(self.buf.name, "missing root entry")
            self._mini = self._read_big(self.root.start, self.root.size, "mini_stream")
        return self._mini

    def _read_big(self, start: int, size: int, what: str) -> bytes:
        want = min(size, self.max_stream)
        out = bytearray()
        for sid in self.chain(start, what):
            if len(out) >= want:
                break
            out += self._sector(sid)
        return bytes(out[:want])

    def read(self, entry: CfbEntry, max_bytes: int | None = None) -> bytes:
        """Read a stream's content (clamped; accounted in the budget)."""
        cap = self.max_stream if max_bytes is None else min(max_bytes, self.max_stream)
        size = min(entry.size, cap)
        if entry.size < self.cutoff:
            mini = self._mini_stream()
            msz = 1 << self.mini_shift
            out = bytearray()
            for sid in self.chain(entry.start, entry.path, mini=True):
                if len(out) >= size:
                    break
                out += mini[sid * msz : (sid + 1) * msz]
            data = bytes(out[:size])
        else:
            data = self._read_big(entry.start, size, entry.path)
        if len(data) < size:
            self.defects.append(f"short_stream:{entry.path}")
        if self.budget is not None:
            self.budget.consume(len(data))
        return data
