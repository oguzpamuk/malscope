"""Container extractors: ``zip``, ``tar``, ``gzip``, ``iso`` (SEC-12/41/42/48).

* ZIP: CD read first; overlapping, symlink, special and directory entries are
  never opened; declared size/ratio pre-screen; streaming ratio check on
  actually consumed bytes; encrypted entries tried only with the configured
  passwords (FR-14). Entry names are never used as paths (SEC-21).
* TAR: member iteration with ``extractfile`` + bounded chunked reads; links
  and devices are never read.
* GZIP: multi-member bounded decompression with ratio guard.
* ISO: stdlib reader; file extents are sliced (``min(declared, available)``).
"""

from __future__ import annotations

import io
import tarfile
import zipfile
import zlib
from collections.abc import Iterator

from malscope.analyzers._iso import read_iso
from malscope.analyzers._zipdir import ZipCdEntry, read_zip_directory
from malscope.core.enums import LimitName, LocationKind
from malscope.core.errors import BudgetExceeded, ParseFailed
from malscope.core.filetypes import FileType
from malscope.core.models import LimitEvent
from malscope.extractors._base import child, limit_event, parse_issue, register_extractor
from malscope.extractors.base import ChildCandidate, ExtractInput, ExtractionIssue
from malscope.safety.bounded_io import (
    RatioGuard,
    collect,
    gunzip_bounded,
    read_stream_bounded,
    stream_zip_entry,
)

__all__ = ["extract_gzip", "extract_iso", "extract_tar", "extract_zip"]

_V = "1.0.0"
Out = Iterator[ChildCandidate | LimitEvent | ExtractionIssue]


def _prescreen(e: ZipCdEntry, inp: ExtractInput) -> LimitEvent | None:
    lim = inp.limits
    if e.declared_size > lim.max_entry_size:
        return LimitEvent(
            LimitName.ENTRY_SIZE, lim.max_entry_size, e.declared_size, detail="declared size"
        )
    if (
        e.declared_size > lim.compression_ratio_min_size
        and e.declared_size > lim.max_compression_ratio * max(e.compressed_size, 1)
    ):
        return LimitEvent(
            LimitName.COMPRESSION_RATIO,
            lim.max_compression_ratio,
            e.declared_size // max(e.compressed_size, 1),
            detail="declared ratio",
        )
    return None


def _read_entry(
    zf: zipfile.ZipFile, info: zipfile.ZipInfo, inp: ExtractInput
) -> tuple[bytes | None, str | None]:
    pwds: list[str | None] = [None]
    if info.flag_bits & 1:
        pwds = list(inp.passwords[: inp.limits.max_archive_passwords])
    for pwd in pwds:
        try:
            data = collect(
                stream_zip_entry(
                    zf,
                    info,
                    inp.budget,
                    inp.limits,
                    pwd=pwd.encode() if pwd is not None else None,
                    max_out=min(inp.limits.max_entry_size, inp.limits.max_child_in_memory),
                )
            )
            return data, pwd
        except (RuntimeError, zipfile.BadZipFile):  # wrong password / CRC error
            if not info.flag_bits & 1:
                raise  # not encrypted: a CRC/format error is corruption (CR-07)
            continue
    return None, None


def extract_zip(inp: ExtractInput) -> Out:  # noqa: C901 - flat per-entry guard table
    """Yield ZIP entry contents (see module docstring)."""
    try:
        zd = read_zip_directory(
            inp.data.buffer(), max_entries=inp.limits.max_archive_entries_listed
        )
    except ParseFailed as exc:
        yield parse_issue("zip central directory", exc)
        return
    if zd.truncated:
        yield LimitEvent(
            LimitName.ARCHIVE_ENTRIES_LISTED,
            inp.limits.max_archive_entries_listed,
            zd.entries_total,
        )
        return
    by_offset = {e.offset: e for e in zd.entries}
    try:
        zf = zipfile.ZipFile(io.BytesIO(inp.data.buffer()))
    except (zipfile.BadZipFile, OSError, ValueError) as exc:
        yield parse_issue("zip open", exc)
        return
    unmatched = 0
    visited: set[int] = set()
    with zf:
        for info in zf.infolist():
            e = by_offset.get(info.header_offset + zd.prefix) or by_offset.get(info.header_offset)
            if e is None:
                unmatched += 1  # SECBUG-01: never drop an entry silently (coverage gap)
                continue
            visited.add(e.offset)
            if e.is_dir or e.is_symlink or e.is_special or e.offset in zd.overlap_offsets:
                continue
            event = _prescreen(e, inp)
            if event is not None:
                yield event
                continue
            try:
                data, pwd = _read_entry(zf, info, inp)
            except BudgetExceeded as exc:
                yield limit_event(exc, detail=f"zip entry at {e.offset}")
                continue
            except (
                NotImplementedError,
                OSError,
                EOFError,
                ValueError,
                RuntimeError,
                zipfile.BadZipFile,
                zlib.error,
            ) as exc:
                yield parse_issue(f"zip entry at {e.offset}", exc)
                continue
            if data is None:
                continue
            yield child(
                "zip",
                _V,
                LocationKind.ARCHIVE_ENTRY,
                data,
                name_raw=e.name,
                offset=e.offset,
                # Bytes the member really occupies (LFH + compressed data), not its
                # inflated size: GEN-007/009 must still see data hidden between
                # members (SECBUG-08).
                length=max(e.data_end - e.offset, 0) or None,
                password=pwd,
            )
    unmatched += sum(1 for e in zd.entries if e.offset not in visited)
    if unmatched:
        yield LimitEvent(
            LimitName.ARCHIVE_ENTRIES_LISTED,
            inp.limits.max_archive_entries_listed,
            zd.entries_total,
            detail=f"{unmatched} entries not reachable through the central directory",
        )


def extract_tar(inp: ExtractInput) -> Out:
    """Yield regular TAR members (links/devices never read)."""
    produced = 0
    try:
        with tarfile.open(fileobj=io.BytesIO(inp.data.buffer()), mode="r:") as tf:
            while True:
                inp.budget.check()
                member = tf.next()
                if member is None or produced >= inp.limits.max_children_per_artifact:
                    return
                if not member.isreg():
                    continue
                fh = tf.extractfile(member)
                if fh is None:
                    continue
                try:
                    data = collect(
                        read_stream_bounded(
                            fh,
                            inp.budget,
                            max_out=min(inp.limits.max_entry_size, inp.limits.max_child_in_memory),
                        )
                    )
                except BudgetExceeded as exc:
                    yield limit_event(exc, detail=f"tar member at {member.offset}")
                    continue
                produced += 1
                yield child(
                    "tar",
                    _V,
                    LocationKind.ARCHIVE_ENTRY,
                    data,
                    name_raw=member.name.encode("utf-8", "surrogateescape"),
                    offset=member.offset,
                )
    except (tarfile.TarError, ValueError, OverflowError, EOFError) as exc:
        yield parse_issue("tar", exc)
        return


def extract_gzip(inp: ExtractInput) -> Out:
    """Yield the decompressed gzip stream (all members concatenated)."""
    raw = inp.data.buffer()
    name = None
    if bytes(raw[3:4]) and raw[3] & 8:
        end = bytes(raw[10 : 10 + 4096]).find(b"\x00")
        name = bytes(raw[10 : 10 + end]) if end > 0 else None
    guard = RatioGuard.from_limits(inp.limits)
    try:
        data = collect(
            gunzip_bounded(
                raw,
                inp.budget,
                max_out=min(inp.limits.max_entry_size, inp.limits.max_child_in_memory),
                ratio=guard,
            )
        )
    except BudgetExceeded as exc:
        yield limit_event(exc, detail="gzip", observed=guard.produced)
        return
    except zlib.error as exc:  # corrupt stream: nothing to extract, but say so (CR-07)
        yield parse_issue("gzip stream", exc)
        return
    yield child(
        "gzip", _V, LocationKind.ARCHIVE_ENTRY, data, name_raw=name or b"gzip-content", offset=0
    )


def extract_iso(inp: ExtractInput) -> Out:
    """Yield ISO 9660 files (plus files only visible in the Joliet view)."""
    try:
        img = read_iso(
            inp.data.buffer(), inp.budget, max_entries=inp.limits.max_archive_entries_listed
        )
    except ParseFailed as exc:
        yield parse_issue("iso volume", exc)
        return
    seen: set[int] = set()
    entries = img.views.get("iso9660", []) + img.views.get("joliet", [])
    for e in entries:
        if e.is_dir or e.lba in seen:
            continue
        seen.add(e.lba)
        size = min(e.size, inp.limits.max_child_in_memory, max(0, inp.data.size - e.lba * 2048))
        data = inp.data.read(e.lba * 2048, size)
        inp.budget.consume(len(data))
        yield child(
            "iso", _V, LocationKind.DISK_IMAGE_ENTRY, data, name_raw=e.path, offset=e.lba * 2048
        )


register_extractor("zip", _V, (FileType.ZIP, FileType.JAR, FileType.APK), extract_zip)
register_extractor("tar", _V, (FileType.TAR,), extract_tar)
register_extractor("gzip", _V, (FileType.GZIP,), extract_gzip)
register_extractor("iso", _V, (FileType.ISO,), extract_iso)
