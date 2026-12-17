"""Own ZIP central-directory reader (SEC-41, SEC-12, CL 4.12).

Reads EOCD and CD entries *before* ``zipfile.ZipFile`` is ever constructed,
so entry count limits apply up front (ST-15). Also scans local file headers
to report LFH/CD mismatches, overlapping entries, prepended data and
concatenated archives (ARC-009, ARC-005).
"""

from __future__ import annotations

import itertools
import struct
from dataclasses import dataclass, field

from malscope.analyzers._common import Buf
from malscope.core.errors import ParseFailed

__all__ = ["ZipCdEntry", "ZipDirectory", "read_zip_directory"]

_EOCD = b"PK\x05\x06"
_EOCD64 = b"PK\x06\x06"
_EOCD64_LOC = b"PK\x06\x07"
_CDH = b"PK\x01\x02"
_LFH = b"PK\x03\x04"
_U16_MAX = 0xFFFF
_U32_MAX = 0xFFFFFFFF
_ZIP64_EXTRA = 0x0001


@dataclass(slots=True)
class ZipCdEntry:
    """One central directory record (``offset`` is absolute in the file)."""

    name: bytes
    flags: int
    method: int
    crc: int
    compressed_size: int
    declared_size: int
    made_by: int
    external_attr: int
    offset: int
    comment: bytes
    extra: bytes
    #: End of the compressed data (LFH + name + extra + compressed size); 0 if no LFH.
    data_end: int = 0

    @property
    def is_dir(self) -> bool:
        """Directory entry (trailing slash or DOS dir attribute)."""
        return self.name.endswith((b"/", b"\\")) or bool(self.external_attr & 0x10)

    @property
    def unix_mode(self) -> int | None:
        """Unix ``st_mode`` when made by Unix (host 3), else ``None``."""
        return (self.external_attr >> 16) & 0xFFFF if self.made_by >> 8 == 3 else None

    @property
    def is_symlink(self) -> bool:
        """Unix ``S_IFLNK`` in ``external_attr`` (ST-23)."""
        mode = self.unix_mode
        return mode is not None and (mode & 0o170000) == 0o120000

    @property
    def is_special(self) -> bool:
        """Device/FIFO/socket Unix modes."""
        mode = self.unix_mode
        return mode is not None and (mode & 0o170000) in (0o020000, 0o060000, 0o010000, 0o140000)

    @property
    def encrypted(self) -> bool:
        """Encryption flag bit or AES extra field (0x9901)."""
        return bool(self.flags & 1) or b"\x01\x99" in self.extra[:64]


@dataclass(slots=True)
class ZipDirectory:
    """Central directory plus structural anomalies."""

    entries: list[ZipCdEntry]
    entries_total: int
    comment: bytes
    eocd_offset: int
    end_offset: int
    prefix: int
    anomalies: list[str] = field(default_factory=list)
    anomaly_entries: list[bytes] = field(default_factory=list)
    truncated: bool = False
    overlap_offsets: set[int] = field(default_factory=set)
    zip64: bool = False
    #: ``(lfh_offset, data_end)`` of every entry: the bytes the member really occupies.
    member_ranges: list[tuple[int, int]] = field(default_factory=list)


def _find_eocd(buf: Buf) -> int:
    tail_start = max(0, buf.size - (0xFFFF + 22))
    tail = buf.clamped(tail_start, buf.size - tail_start)
    pos = tail.rfind(_EOCD)
    while pos >= 0:
        (clen,) = struct.unpack_from("<H", tail, pos + 20) if pos + 22 <= len(tail) else (-1,)
        if pos + 22 + clen <= len(tail):
            return tail_start + pos
        pos = tail.rfind(_EOCD, 0, pos)
    raise ParseFailed(buf.name, "no end of central directory")


def _zip64_extra(extra: bytes, usize: int, csize: int, off: int) -> tuple[int, int, int]:
    """Resolve saturated 32-bit fields from the zip64 extra field (APPNOTE 4.5.3)."""
    pos = 0
    while pos + 4 <= len(extra):
        tag, size = struct.unpack_from("<HH", extra, pos)
        body = extra[pos + 4 : pos + 4 + size]
        pos += 4 + size
        if tag != _ZIP64_EXTRA:
            continue
        values = [struct.unpack_from("<Q", body, i)[0] for i in range(0, len(body) - 7, 8)]
        fields = [usize, csize, off]
        for i, current in enumerate(fields):
            if current == _U32_MAX and values:
                fields[i] = values.pop(0)
        return fields[0], fields[1], fields[2]
    return usize, csize, off


def _parse_cd(buf: Buf, cd_start: int, total: int, max_entries: int) -> list[ZipCdEntry]:
    out: list[ZipCdEntry] = []
    pos = cd_start
    for _ in range(min(total, max_entries)):
        if buf.clamped(pos, 4) != _CDH:
            break
        (
            made,
            _need,
            flags,
            method,
            _t,
            _d,
            crc,
            csize,
            usize,
            nlen,
            xlen,
            clen,
            _disk,
            _ia,
            ext,
            off,
        ) = buf.unpack("<HHHHHHIIIHHHHHII", pos + 4)
        name = buf.clamped(pos + 46, nlen)
        extra = buf.clamped(pos + 46 + nlen, xlen)
        comment = buf.clamped(pos + 46 + nlen + xlen, clen)
        if _U32_MAX in (usize, csize, off):
            usize, csize, off = _zip64_extra(extra, usize, csize, off)
        out.append(
            ZipCdEntry(name, flags, method, crc, csize, usize, made, ext, off, comment, extra)
        )
        pos += 46 + nlen + xlen + clen
    return out


def _lfh_checks(buf: Buf, zd: ZipDirectory) -> None:
    ranges: list[tuple[int, int, bytes]] = []
    for e in zd.entries:
        e.offset += zd.prefix
        if buf.clamped(e.offset, 4) != _LFH:
            zd.anomalies.append("lfh_missing")
            continue
        _v, flags, method, _t, _d, crc, csize, usize, nlen, xlen = buf.unpack(
            "<HHHHHIIIHH", e.offset + 4
        )
        lname = buf.clamped(e.offset + 30, nlen)
        zip64_sizes = _U32_MAX in (csize, usize)
        sizes_ok = (
            flags & 0x08
            or zip64_sizes
            or (crc, csize, usize) == (e.crc, e.compressed_size, e.declared_size)
        )
        if lname != e.name or method != e.method or not sizes_ok:
            zd.anomalies.append("lfh_cd_mismatch")
        data_start = e.offset + 30 + nlen + xlen
        e.data_end = min(data_start + e.compressed_size, buf.size)
        ranges.append((e.offset, data_start + e.compressed_size, e.name))
    zd.member_ranges = [(s, min(end, buf.size)) for s, end, _ in ranges]
    ranges.sort()
    for (s1, e1, _n1), (s2, _e2, n2) in itertools.pairwise(ranges):
        if s2 < e1 or s1 == s2:
            zd.anomalies.append("overlapping_entries")
            zd.anomaly_entries.append(n2)
            zd.overlap_offsets.update((s1, s2))


def _count_cdh(buf: Buf, end: int) -> int:
    """Count central directory signatures before ``end`` (bounded window, fail-closed probe)."""
    start = max(0, end - 64 * 1024 * 1024)
    return buf.clamped(start, end - start).count(_CDH)


def _scan_hidden_lfh(buf: Buf, zd: ZipDirectory, limit: int) -> None:
    known = {e.offset for e in zd.entries}
    window = buf.clamped(0, min(buf.size, 64 * 1024 * 1024))
    if window.count(_EOCD) > 1:
        zd.anomalies.append("multiple_eocd")
        if window.find(_CDH) < zd.eocd_offset - len(_EOCD) and window.find(_EOCD) < zd.eocd_offset:
            zd.anomalies.append("concatenated_zip")
    pos = window.find(_LFH)
    found = 0
    while pos >= 0 and found < limit:
        if pos not in known and pos + 30 <= len(window):
            nlen = struct.unpack_from("<H", window, pos + 26)[0]
            if 0 < nlen <= 1024 and struct.unpack_from("<H", window, pos + 4)[0] <= 63:
                zd.anomalies.append("lfh_only_entries")
                zd.anomaly_entries.append(window[pos + 30 : pos + 30 + nlen])
                found += 1
        pos = window.find(_LFH, pos + 4)


def _read_zip64_eocd(buf: Buf, eocd: int) -> tuple[int, int, int, int] | None:
    """``(eocd64_pos, total, cd_size, cd_off)`` from the zip64 locator/record, else ``None``."""
    loc = eocd - 20
    if loc < 0 or buf.clamped(loc, 4) != _EOCD64_LOC:
        return None
    (rec_off,) = buf.unpack("<Q", loc + 8)
    candidates = [rec_off, loc - 56]  # declared offset, then "directly before the locator"
    for pos in candidates:
        if 0 <= pos <= loc - 56 and buf.clamped(pos, 4) == _EOCD64:
            _n_this, total, cd_size, cd_off = buf.unpack("<QQQQ", pos + 24)
            return pos, total, cd_size, cd_off
    return None


def read_zip_directory(
    data: bytes | memoryview, *, max_entries: int = 100_000, name: str = "zip"
) -> ZipDirectory:
    """Parse EOCD + CD; never builds ``zipfile.ZipFile``.

    Raises:
        ParseFailed: No EOCD or CD outside the file.
    """
    buf = Buf(data, name)
    eocd = _find_eocd(buf)
    _disk, _cdisk, _n_this, total, cd_size, cd_off, clen = buf.unpack("<HHHHIIH", eocd + 4)
    comment = buf.clamped(eocd + 22, clen)
    cd_end = eocd
    z64 = _read_zip64_eocd(buf, eocd)
    if z64 is not None:
        # ZIP64 (ST-15, SECBUG-01): >65 535 entries or >4 GiB offsets. The 16/32-bit
        # EOCD fields are saturated; the zip64 record is authoritative.
        cd_end, total, cd_size, cd_off = z64
    elif total == _U16_MAX:
        # Saturated count without a zip64 record: count the CD records instead of
        # silently stopping at 65 535 (fail closed).
        total = max(total, _count_cdh(buf, eocd))
    prefix = cd_end - (cd_off + cd_size)
    if prefix < 0 or cd_off + prefix > buf.size:
        raise ParseFailed(name, "central directory outside file")
    entries = _parse_cd(buf, cd_off + prefix, total, max_entries)
    zd = ZipDirectory(entries, total, comment, eocd, eocd + 22 + clen, prefix)
    zd.zip64 = z64 is not None
    zd.truncated = total > max_entries
    if prefix > 0:
        zd.anomalies.append("prepended_data")
    if len(entries) < min(total, max_entries):
        zd.anomalies.append("cd_truncated")
    _lfh_checks(buf, zd)
    if entries and min(e.offset for e in entries) > 0 and "prepended_data" not in zd.anomalies:
        zd.anomalies.append("prepended_data")
    _scan_hidden_lfh(buf, zd, 1000)
    zd.anomalies = list(dict.fromkeys(zd.anomalies))
    return zd
