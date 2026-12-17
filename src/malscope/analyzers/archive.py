"""``archive`` analyzer: container listing before any extraction (SEC-41..43/48).

* ZIP: own central-directory reader (entry limit before ``ZipFile``), LFH/CD
  mismatch, overlap, prepend, concatenation, symlink/special entries.
* TAR: ``tarfile`` iteration (never ``extract``); links and devices are only
  recorded. Header errors (e.g. CVE-2025-8194 class) become anomalies.
* GZIP: member header (FNAME) and ISIZE; content is extracted by ``gzip``.
* ISO 9660/Joliet: stdlib reader with extent-loop detection.
* CAB: CFFILE names. RAR4/RAR5: file header names, encryption flags.
  7z: signature only (``listing_unsupported``; ADR-22 / A-5).
"""

from __future__ import annotations

import io
import struct
import tarfile
import zlib

from malscope.analyzers._common import Buf, decode, parse_guard
from malscope.analyzers._iso import read_iso
from malscope.analyzers._register import register
from malscope.analyzers._zipdir import ZipCdEntry, read_zip_directory
from malscope.analyzers.base import AnalyzerInput, AnalyzerSpec
from malscope.core.errors import ParseFailed
from malscope.core.filetypes import GROUPS, FileType
from malscope.core.modelkeys import ARCHIVE
from malscope.core.parsed import ArchiveEntry, ArchiveListing
from malscope.safety.text import display_name, raw_name_b64

__all__ = ["analyze_archive"]

_F = FileType
_ZIP_LIKE = frozenset({_F.ZIP, _F.JAR, _F.APK})


def _entry(raw: bytes, **kw: object) -> ArchiveEntry:
    defaults: dict[str, object] = {
        "is_dir": False,
        "is_symlink": False,
        "is_hardlink": False,
        "is_special": False,
        "link_target": None,
        "compressed_size": 0,
        "declared_size": 0,
        "encrypted": False,
        "hidden": False,
    }
    defaults.update(kw)
    return ArchiveEntry(name_display=display_name(raw), name_raw_b64=raw_name_b64(raw), **defaults)  # type: ignore[arg-type]


def _zip_link_target(buf: Buf, e: ZipCdEntry) -> str | None:
    if e.compressed_size > 4096 or e.encrypted:
        return None
    nlen, xlen = struct.unpack_from("<HH", buf.clamped(e.offset + 26, 4).ljust(4, b"\x00"))
    raw = buf.clamped(e.offset + 30 + nlen + xlen, e.compressed_size)
    if e.method == 8:
        d = zlib.decompressobj(-15)
        raw = d.decompress(raw, 4096)
    return decode(raw[:4096])


def _zip(inp: AnalyzerInput) -> ArchiveListing:
    zd = read_zip_directory(inp.data.buffer(), max_entries=inp.limits.max_archive_entries_listed)
    buf = Buf(inp.data.buffer(), "archive")
    entries = []
    for e in zd.entries:
        dos = e.external_attr & 0xFF
        entries.append(
            _entry(
                e.name,
                is_dir=e.is_dir,
                is_symlink=e.is_symlink,
                is_special=e.is_special,
                link_target=_zip_link_target(buf, e) if e.is_symlink else None,
                compressed_size=e.compressed_size,
                declared_size=e.declared_size,
                encrypted=e.encrypted,
                hidden=bool(dos & 0x06),
                header_offset=e.offset,
                comment=decode(e.comment) if e.comment else None,
            )
        )
    return ArchiveListing(
        format=inp.artifact.real_type if inp.artifact.real_type in _ZIP_LIKE else _F.ZIP,
        entries=tuple(entries),
        entries_total=zd.entries_total,
        encrypted_header=False,
        comment=decode(zd.comment) if zd.comment else None,
        anomalies=tuple(
            zd.anomalies + (["trailing_data"] if zd.end_offset < inp.data.size else [])
        ),
        truncated=zd.truncated,
        anomaly_entries=tuple(display_name(n) for n in zd.anomaly_entries),
    )


def _tar(inp: AnalyzerInput) -> ArchiveListing:
    entries: list[ArchiveEntry] = []
    anomalies: list[str] = []
    truncated = False
    try:
        with tarfile.open(fileobj=io.BytesIO(inp.data.buffer()), mode="r:") as tf:
            while True:
                inp.budget.check()
                if len(entries) >= inp.limits.max_archive_entries_listed:
                    truncated = True
                    break
                info = tf.next()
                if info is None:
                    break
                raw = info.name.encode("utf-8", "surrogateescape")
                entries.append(
                    _entry(
                        raw,
                        is_dir=info.isdir(),
                        is_symlink=info.issym(),
                        is_hardlink=info.islnk(),
                        is_special=info.isdev() or info.isfifo(),
                        link_target=info.linkname or None,
                        compressed_size=max(info.size, 0),
                        declared_size=max(info.size, 0),
                        hidden=raw.rsplit(b"/", 1)[-1].startswith(b"."),
                        header_offset=info.offset,
                    )
                )
    except (tarfile.TarError, ValueError, OverflowError) as exc:
        if not entries:
            raise ParseFailed("archive", f"tar: {type(exc).__name__}") from exc
        anomalies.append("tar_header_error")
        truncated = True
    return ArchiveListing(
        _F.TAR, tuple(entries), len(entries), False, None, tuple(anomalies), truncated
    )


def _gzip(inp: AnalyzerInput) -> ArchiveListing:
    buf = Buf(inp.data.buffer(), "archive")
    if buf.clamped(0, 3) != b"\x1f\x8b\x08":
        raise ParseFailed("archive", "bad gzip header")
    flags = buf.u8(3)
    pos = 10
    if flags & 4:
        pos += 2 + buf.u16(pos)
    name = buf.cstr(pos, 4096) if flags & 8 else b""
    isize = buf.u32(buf.size - 4) if buf.size >= 18 else 0
    return ArchiveListing(
        _F.GZIP,
        (_entry(name or b"data", compressed_size=buf.size, declared_size=isize),),
        1,
        False,
        None,
        (),
    )


def _iso(inp: AnalyzerInput) -> ArchiveListing:
    img = read_iso(inp.data.buffer(), inp.budget, max_entries=inp.limits.max_archive_entries_listed)
    primary = img.views.get("iso9660", [])
    entries = [
        _entry(
            e.path.encode(),
            is_dir=e.is_dir,
            compressed_size=e.size,
            declared_size=e.size,
            hidden=e.hidden,
            header_offset=e.lba * 2048,
        )
        for e in primary
    ]
    anomalies = list(img.defects)
    jol = img.views.get("joliet")
    names = {e.path.lower() for e in primary}
    extra = [e for e in jol or [] if e.path.lower() not in names and not e.is_dir]
    if jol is not None and extra:
        anomalies.append("fs_view_mismatch")
    info = dict(img.volume_info)
    if jol is not None:
        info["views"] = "iso9660,joliet"
    return ArchiveListing(
        _F.ISO,
        tuple(entries),
        len(entries),
        False,
        None,
        tuple(anomalies),
        img.truncated,
        volume_info=info,
        anomaly_entries=tuple(display_name(e.path) for e in extra),
    )


def _cab(inp: AnalyzerInput) -> ArchiveListing:
    buf = Buf(inp.data.buffer(), "archive")
    coff = buf.u32(16)
    nfiles, flags = buf.u16(28), buf.u16(30)
    entries = []
    pos = coff
    for _ in range(min(nfiles, inp.limits.max_archive_entries_listed)):
        size, _off, _fold, _d, _t, attrs = buf.unpack("<IIHHHH", pos)
        raw = buf.cstr(pos + 16, 1024)
        entries.append(_entry(raw, declared_size=size, hidden=bool(attrs & 0x02)))
        pos += 16 + len(raw) + 1
    _ = flags
    return ArchiveListing(_F.CAB, tuple(entries), nfiles, False, None, ())


def _vint(buf: Buf, pos: int) -> tuple[int, int]:
    value = shift = 0
    for _ in range(10):
        b = buf.u8(pos)
        pos += 1
        value |= (b & 0x7F) << shift
        shift += 7
        if not b & 0x80:
            break
    return value, pos


def _rar5(inp: AnalyzerInput, buf: Buf) -> tuple[list[ArchiveEntry], bool]:
    entries: list[ArchiveEntry] = []
    pos = 8
    for _ in range(inp.limits.max_archive_entries_listed):
        if pos + 7 > buf.size:
            break
        size, p = _vint(buf, pos + 4)
        hstart = p
        htype, p = _vint(buf, p)
        hflags, p = _vint(buf, p)
        if htype == 4:
            return entries, True
        extra = data_size = 0
        if hflags & 1:
            extra, p = _vint(buf, p)
        if hflags & 2:
            data_size, p = _vint(buf, p)
        if htype == 2:
            fflags, p = _vint(buf, p)
            unp, p = _vint(buf, p)
            _attr, p = _vint(buf, p)
            p += 4 if fflags & 2 else 0
            p += 4 if fflags & 4 else 0
            _comp, p = _vint(buf, p)
            _host, p = _vint(buf, p)
            nlen, p = _vint(buf, p)
            raw = buf.clamped(p, min(nlen, 4096))
            ext_area = buf.clamped(hstart + size - extra, extra)
            entries.append(
                _entry(
                    raw,
                    is_dir=bool(fflags & 1),
                    compressed_size=data_size,
                    declared_size=unp,
                    encrypted=b"\x01" in ext_area[:2],
                )
            )
        elif htype == 5:
            break
        pos = hstart + size + data_size
    return entries, False


def _rar4(inp: AnalyzerInput, buf: Buf) -> tuple[list[ArchiveEntry], bool]:
    entries: list[ArchiveEntry] = []
    pos = 7
    for _ in range(inp.limits.max_archive_entries_listed):
        if pos + 7 > buf.size:
            break
        _crc, htype, flags, hsize = buf.unpack("<HBHH", pos)
        if hsize < 7:
            break
        add = buf.u32(pos + 7) if flags & 0x8000 else 0
        if htype == 0x73 and flags & 0x80:
            return entries, True
        if htype == 0x74:
            pack, unp = buf.u32(pos + 7), buf.u32(pos + 11)
            nlen = buf.u16(pos + 26)
            raw = buf.clamped(pos + 32, nlen).split(b"\x00")[0]
            entries.append(
                _entry(
                    raw,
                    compressed_size=pack,
                    declared_size=unp,
                    encrypted=bool(flags & 4),
                    is_dir=flags & 0xE0 == 0xE0,
                )
            )
        pos += hsize + add
    return entries, False


def _rar(inp: AnalyzerInput) -> ArchiveListing:
    buf = Buf(inp.data.buffer(), "archive")
    rar5 = buf.clamped(0, 8) == b"Rar!\x1a\x07\x01\x00"
    entries, enc_header = (_rar5 if rar5 else _rar4)(inp, buf)
    return ArchiveListing(
        _F.RAR, tuple(entries), len(entries), enc_header, None, ("content_not_extracted",)
    )


def analyze_archive(inp: AnalyzerInput) -> ArchiveListing:
    """Produce the :class:`ArchiveListing` for archives and disk images."""
    ftype = inp.artifact.real_type
    with parse_guard("archive"):
        if ftype in _ZIP_LIKE or ftype is _F.OOXML:
            return _zip(inp)
        handlers = {_F.TAR: _tar, _F.GZIP: _gzip, _F.ISO: _iso, _F.CAB: _cab, _F.RAR: _rar}
        if ftype in handlers:
            return handlers[ftype](inp)
        if ftype is _F.SEVEN_Z:
            return ArchiveListing(_F.SEVEN_Z, (), 0, False, None, ("listing_unsupported",))
        raise ParseFailed("archive", f"unsupported container {ftype.value}")


register(
    "archive",
    AnalyzerSpec(
        key=ARCHIVE,
        applies_to=GROUPS["archive"] | GROUPS["diskimage"] | {_F.JAR, _F.APK},
        fn=analyze_archive,
    ),
)
