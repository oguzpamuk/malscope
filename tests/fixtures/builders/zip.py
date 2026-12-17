"""ZIP / TAR / GZIP fixture builders (stdlib only).

ZIP files are written by hand (not ``zipfile``) so flags, attributes and
header values can lie on purpose. Bombs are produced by compressing a reused
zero buffer chunk by chunk; the uncompressed data never exists in memory or
on disk (04_SECURITY 5.1).

Public API::

    ZipEntrySpec
    make_zip(entries, *, comment=b"", prefix=b"", suffix=b"") -> bytes
    make_zip_bomb(uncompressed_size, *, name="zeros.bin") -> bytes
    make_overlapping_zip(count=4) -> bytes                # quoted-overlap (ST-03)
    make_nested_zip(depth, leaf=b"malscope-test") -> bytes  # ST-08
    make_zip_many(count, *, identical=True) -> bytes       # ST-10 / ST-15
    make_tar(members) -> bytes / TarMemberSpec
    make_gzip(data, *, name="data.bin", members=1) -> bytes
    make_gzip_bomb(uncompressed_size) -> bytes
"""

from __future__ import annotations

import io
import struct
import tarfile
import zlib
from collections.abc import Iterable, Sequence
from dataclasses import dataclass

DOS_TIME, DOS_DATE = 0, (2024 - 1980) << 9 | 1 << 5 | 1  # 2024-01-01 00:00 (deterministic)
EICAR = rb"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"


@dataclass(frozen=True)
class ZipEntrySpec:
    """One ZIP entry.

    Attributes:
        name: entry name (str is UTF-8 encoded and flagged; bytes kept raw).
        data: uncompressed content.
        compress: deflate (True) or store.
        encrypted: set the encryption flag bit (content is NOT encrypted;
            checks only look at the flag, CAT 11.2).
        unix_mode: e.g. ``0o120777`` for a symlink (``data`` = link target).
        dos_attr: DOS attribute byte (``0x02`` hidden, ``0x04`` system, ``0x10`` dir).
        declared_size: lie about the uncompressed size in the CD/LFH.
        comment: per-entry comment.
    """

    name: str | bytes
    data: bytes = b""
    compress: bool = True
    encrypted: bool = False
    unix_mode: int | None = None
    dos_attr: int = 0
    declared_size: int | None = None
    comment: bytes = b""


def _deflate(chunks: Iterable[bytes]) -> tuple[bytes, int, int]:
    comp = zlib.compressobj(9, zlib.DEFLATED, -15)
    out = bytearray()
    crc = 0
    size = 0
    for chunk in chunks:
        crc = zlib.crc32(chunk, crc)
        size += len(chunk)
        out += comp.compress(chunk)
    out += comp.flush()
    return bytes(out), crc, size


def _entry_parts(spec: ZipEntrySpec) -> tuple[bytes, bytes, int, int, int, int]:
    raw_name = spec.name.encode() if isinstance(spec.name, str) else spec.name
    if spec.compress and spec.data:
        payload, crc, size = _deflate([spec.data])
        method = 8
    else:
        payload, crc, size, method = spec.data, zlib.crc32(spec.data), len(spec.data), 0
    flags = (0x800 if isinstance(spec.name, str) else 0) | (1 if spec.encrypted else 0)
    return raw_name, payload, crc, size, method, flags


def _write_zip(
    items: Sequence[tuple[ZipEntrySpec, bytes, bytes, int, int, int, int]],
    comment: bytes,
    prefix: bytes,
    local_offsets: Sequence[int] | None = None,
) -> bytes:
    out = bytearray(prefix)
    cd = bytearray()
    offsets: list[int] = []
    for spec, raw_name, payload, crc, size, method, flags in items:
        offsets.append(len(out))
        declared = spec.declared_size if spec.declared_size is not None else size
        out += (
            struct.pack(
                "<IHHHHHIIIHH",
                0x04034B50,
                20,
                flags,
                method,
                DOS_TIME,
                DOS_DATE,
                crc,
                len(payload),
                declared,
                len(raw_name),
                0,
            )
            + raw_name
            + payload
        )
    for i, (spec, raw_name, payload, crc, size, method, flags) in enumerate(items):
        declared = spec.declared_size if spec.declared_size is not None else size
        if spec.unix_mode is not None:
            version_made, ext_attr = (3 << 8) | 20, (spec.unix_mode << 16) | spec.dos_attr
        else:
            version_made, ext_attr = 20, spec.dos_attr
        off = local_offsets[i] if local_offsets is not None else offsets[i]
        cd += struct.pack(
            "<IHHHHHHIIIHHHHHII",
            0x02014B50,
            version_made,
            20,
            flags,
            method,
            DOS_TIME,
            DOS_DATE,
            crc,
            len(payload),
            declared,
            len(raw_name),
            0,
            len(spec.comment),
            0,
            0,
            ext_attr,
            off,
        )
        cd += raw_name + spec.comment
    cd_off = len(out)
    out += cd
    out += (
        struct.pack(
            "<IHHHHIIH", 0x06054B50, 0, 0, len(items), len(items), len(cd), cd_off, len(comment)
        )
        + comment
    )
    return bytes(out)


def make_zip(
    entries: Sequence[ZipEntrySpec | tuple[str | bytes, bytes]],
    *,
    comment: bytes = b"",
    prefix: bytes = b"",
    suffix: bytes = b"",
) -> bytes:
    """Build a ZIP archive. ``prefix`` is prepended data (offsets are kept correct)."""
    specs = [e if isinstance(e, ZipEntrySpec) else ZipEntrySpec(e[0], e[1]) for e in entries]
    items = [(s, *_entry_parts(s)) for s in specs]
    return _write_zip(items, comment, prefix) + suffix


def _zero_chunks(total: int, chunk: int = 1 << 20) -> Iterable[bytes]:
    zero = bytes(chunk)
    remaining = total
    while remaining > 0:
        n = min(chunk, remaining)
        yield zero if n == chunk else zero[:n]
        remaining -= n


def make_zip_bomb(uncompressed_size: int, *, name: str = "zeros.bin") -> bytes:
    """Single-entry ZIP whose deflated entry expands to ``uncompressed_size`` zeros (ST-01)."""
    payload, crc, size = _deflate(_zero_chunks(uncompressed_size))
    spec = ZipEntrySpec(name)
    raw = name.encode()
    return _write_zip([(spec, raw, payload, crc, size, 8, 0x800)], b"", b"")


def make_overlapping_zip(count: int = 4, kernel_size: int = 1 << 20) -> bytes:
    """``count`` CD entries all pointing at the same local header (ST-03)."""
    payload, crc, size = _deflate(_zero_chunks(kernel_size))
    items = [
        (ZipEntrySpec(f"f{i}.bin"), f"f{i}.bin".encode(), payload, crc, size, 8, 0x800)
        for i in range(count)
    ]
    # Write only the first local entry, then CD entries that all reference offset 0.
    first = _write_zip(items[:1], b"", b"")
    lfh_end = first.index(b"PK\x01\x02")
    body = bytearray(first[:lfh_end])
    cd = bytearray()
    for _spec, raw, pl, c, s, m, f in items:
        cd += (
            struct.pack(
                "<IHHHHHHIIIHHHHHII",
                0x02014B50,
                20,
                20,
                f,
                m,
                DOS_TIME,
                DOS_DATE,
                c,
                len(pl),
                s,
                len(raw),
                0,
                0,
                0,
                0,
                0,
                0,
            )
            + raw
        )
    cd_off = len(body)
    body += cd + struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, count, count, len(cd), cd_off, 0)
    return bytes(body)


def make_nested_zip(depth: int, leaf: bytes = b"malscope-test") -> bytes:
    """``depth`` levels of ZIP-in-ZIP around ``leaf`` (ST-08)."""
    data = leaf
    for level in range(depth):
        data = make_zip([ZipEntrySpec(f"level{depth - level}.zip" if level else "leaf.txt", data)])
    return data


def make_zip_many(count: int, *, identical: bool = True) -> bytes:
    """ZIP with ``count`` small entries (identical or distinct content)."""
    entries = [
        ZipEntrySpec(
            f"e{i:06d}.txt", b"same" if identical else f"entry {i}".encode(), compress=False
        )
        for i in range(count)
    ]
    return make_zip(entries)


# --------------------------------------------------------------------------- #
# TAR / GZIP
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class TarMemberSpec:
    """One TAR member; ``kind`` is ``file``/``dir``/``symlink``/``hardlink``/``chr``/``fifo``."""

    name: str
    data: bytes = b""
    kind: str = "file"
    linkname: str = ""
    mode: int = 0o644


_TAR_TYPES = {
    "file": tarfile.REGTYPE,
    "dir": tarfile.DIRTYPE,
    "symlink": tarfile.SYMTYPE,
    "hardlink": tarfile.LNKTYPE,
    "chr": tarfile.CHRTYPE,
    "fifo": tarfile.FIFOTYPE,
}


def make_tar(
    members: Sequence[TarMemberSpec | tuple[str, bytes]], *, fmt: int = tarfile.PAX_FORMAT
) -> bytes:
    """Build an uncompressed TAR in memory (writing only; nothing is extracted)."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=fmt) as tf:
        for m in members:
            spec = m if isinstance(m, TarMemberSpec) else TarMemberSpec(m[0], m[1])
            info = tarfile.TarInfo(spec.name)
            info.type = _TAR_TYPES[spec.kind]
            info.mode = spec.mode
            info.mtime = 1704067200
            info.linkname = spec.linkname
            info.size = len(spec.data) if spec.kind == "file" else 0
            tf.addfile(info, io.BytesIO(spec.data) if spec.kind == "file" else None)
    return buf.getvalue()


def make_tar_negative_size() -> bytes:
    """TAR header with a negative (base-256) size field - CVE-2025-8194 class (ST-13)."""
    tar = bytearray(make_tar([("a.txt", b"x" * 10)]))
    hdr_start = next(
        i for i in range(0, len(tar), 512) if tar[i + 156] in (0x30, 0)
    )  # first regular header
    tar[hdr_start + 124 : hdr_start + 136] = b"\xff" * 12  # base-256 negative number
    chk = (
        sum(tar[hdr_start : hdr_start + 148]) + 8 * 32 + sum(tar[hdr_start + 156 : hdr_start + 512])
    )
    tar[hdr_start + 148 : hdr_start + 156] = f"{chk:06o}\x00 ".encode()
    return bytes(tar)


def _gzip_member(chunks: Iterable[bytes], name: str) -> bytes:
    header = (
        b"\x1f\x8b\x08\x08" + struct.pack("<I", 1704067200) + b"\x02\xff" + name.encode() + b"\x00"
    )
    payload, crc, size = _deflate(chunks)
    return header + payload + struct.pack("<II", crc, size & 0xFFFFFFFF)


def make_gzip(data: bytes, *, name: str = "data.bin", members: int = 1) -> bytes:
    """gzip stream with ``members`` concatenated members, each carrying ``data``."""
    return b"".join(_gzip_member([data], name) for _ in range(members))


def make_gzip_bomb(uncompressed_size: int) -> bytes:
    """gzip member expanding to ``uncompressed_size`` zeros (ST-04)."""
    return _gzip_member(_zero_chunks(uncompressed_size), "zeros.bin")
