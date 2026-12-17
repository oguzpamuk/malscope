"""Minimal ISO 9660 (+ optional Joliet) image builder (stdlib only).

Public API::

    IsoFileSpec
    make_iso(files, *, volume_id="MALSCOPE", application_id="PYCDLIB", joliet=False,
             joliet_only=(), dir_loop=False) -> bytes

Layout: 16 system sectors, PVD (16), optional Joliet SVD (17), terminator,
L/M path tables, directory extents, then file extents. Directories are one
level deep (``"DIR/FILE.TXT"``) which is all ARC fixtures need.
"""

from __future__ import annotations

import struct
from collections.abc import Sequence
from dataclasses import dataclass

BLOCK = 2048
_DATE = bytes([124, 1, 1, 0, 0, 0, 0])  # 2024-01-01 00:00:00 GMT


def _both16(v: int) -> bytes:
    return struct.pack("<H", v) + struct.pack(">H", v)


def _both32(v: int) -> bytes:
    return struct.pack("<I", v) + struct.pack(">I", v)


@dataclass(frozen=True)
class IsoFileSpec:
    """A file in the image; ``hidden`` sets the ISO 9660 Existence (hidden) flag."""

    path: str
    data: bytes
    hidden: bool = False


def _record(name: bytes, lba: int, size: int, flags: int) -> bytes:
    length = 33 + len(name) + (1 - len(name) % 2)
    rec = (
        bytes([length, 0])
        + _both32(lba)
        + _both32(size)
        + _DATE
        + bytes([flags, 0, 0])
        + _both16(1)
    )
    rec += bytes([len(name)]) + name
    return rec + b"\x00" * (length - len(rec))


def _iso_name(name: str) -> bytes:
    return (name.upper() + ";1").encode("ascii", "replace")


def _joliet_name(name: str) -> bytes:
    return (name + ";1").encode("utf-16-be")


def _dir_extent(
    self_lba: int, parent_lba: int, entries: Sequence[tuple[bytes, int, int, int]]
) -> bytes:
    out = _record(b"\x00", self_lba, BLOCK, 2) + _record(b"\x01", parent_lba, BLOCK, 2)
    for name, lba, size, flags in entries:
        rec = _record(name, lba, size, flags)
        if (len(out) % BLOCK) + len(rec) > BLOCK:
            out += b"\x00" * (-len(out) % BLOCK)
        out += rec
    if len(out) > BLOCK:
        raise ValueError("fixture directory exceeds one sector")
    return out.ljust(BLOCK, b"\x00")


def _pvd(
    kind: int,
    volume_id: str,
    app_id: str,
    space: int,
    root: bytes,
    lpath: int,
    mpath: int,
    ptsize: int,
    joliet: bool,
) -> bytes:
    def text(value: str, size: int) -> bytes:
        if joliet:
            return value.encode("utf-16-be")[:size].ljust(size, b"\x00\x20"[:1])
        return value.encode("ascii", "replace")[:size].ljust(size, b" ")

    d = bytearray(BLOCK)
    d[0] = kind
    d[1:6] = b"CD001"
    d[6] = 1
    d[8:40] = text("MALSCOPE-TEST", 32)
    d[40:72] = text(volume_id, 32)
    d[80:88] = _both32(space)
    if joliet:
        d[88:91] = b"%/E"
    d[120:124] = _both16(1)
    d[124:128] = _both16(1)
    d[128:132] = _both16(BLOCK)
    d[132:140] = _both32(ptsize)
    d[140:144] = struct.pack("<I", lpath)
    d[148:152] = struct.pack(">I", mpath)
    d[156:190] = root
    d[574:702] = text(app_id, 128)
    d[813:830] = b"2024010100000000\x00"
    d[881] = 1
    return bytes(d)


def make_iso(  # noqa: C901 - linear image layout
    files: Sequence[IsoFileSpec | tuple[str, bytes]],
    *,
    volume_id: str = "MALSCOPE",
    application_id: str = "PYCDLIB",
    joliet: bool = False,
    joliet_only: Sequence[IsoFileSpec] = (),
    dir_loop: bool = False,
) -> bytes:
    """Build an ISO image.

    Args:
        files: files visible in the ISO 9660 (and Joliet, if enabled) view.
        joliet: add a Joliet SVD with UCS-2 names.
        joliet_only: files present only in the Joliet view (ARC-012).
        dir_loop: add a subdirectory whose extent points back to the root (ST-14).
    """
    specs = [f if isinstance(f, IsoFileSpec) else IsoFileSpec(f[0], f[1]) for f in files]
    n_desc = 2 + int(joliet)  # PVD [+SVD] + terminator
    lba = 16 + n_desc
    lpath, mpath = lba, lba + 1
    lba += 2
    subdirs = sorted({s.path.split("/")[0] for s in specs if "/" in s.path})
    root_lba = lba
    lba += 1
    sub_lba = {d: lba + i for i, d in enumerate(subdirs)}
    lba += len(subdirs)
    jroot_lba = lba if joliet else 0
    lba += int(joliet)
    loop_lba = root_lba
    data_lba: dict[int, int] = {}
    blobs = []
    all_files = [*specs, *joliet_only]
    for i, spec in enumerate(all_files):
        data_lba[i] = lba
        blobs.append(spec.data.ljust(-(-max(len(spec.data), 1) // BLOCK) * BLOCK, b"\x00"))
        lba += -(-max(len(spec.data), 1) // BLOCK)
    total = lba

    def entries_for(prefix: str | None, jol: bool) -> list[tuple[bytes, int, int, int]]:
        out = []
        pool = all_files if jol else specs
        for i, spec in enumerate(all_files):
            if spec not in pool:
                continue
            parts = spec.path.split("/")
            if (prefix is None and len(parts) == 1) or (
                prefix is not None and parts[0] == prefix and len(parts) == 2
            ):
                name = (_joliet_name if jol else _iso_name)(parts[-1])
                out.append((name, data_lba[i], len(spec.data), 1 if spec.hidden else 0))
        if prefix is None:
            for d in subdirs:
                name = d.encode("utf-16-be") if jol else d.upper().encode()
                out.append((name, sub_lba[d], BLOCK, 2))
            if dir_loop and not jol:
                out.append((b"LOOP", loop_lba, BLOCK, 2))
        return sorted(out)

    root_ext = _dir_extent(root_lba, root_lba, entries_for(None, False))
    sub_exts = [_dir_extent(sub_lba[d], root_lba, entries_for(d, False)) for d in subdirs]
    path_l = struct.pack("<BBIH", 1, 0, root_lba, 1) + b"\x00\x00"
    path_m = struct.pack(">BBIH", 1, 0, root_lba, 1) + b"\x00\x00"
    root_rec = _record(b"\x00", root_lba, BLOCK, 2)
    out = bytearray(b"\x00" * 16 * BLOCK)
    out += _pvd(1, volume_id, application_id, total, root_rec, lpath, mpath, len(path_l), False)
    if joliet:
        out += _pvd(
            2,
            volume_id,
            application_id,
            total,
            _record(b"\x00", jroot_lba, BLOCK, 2),
            lpath,
            mpath,
            len(path_l),
            True,
        )
    term = bytearray(BLOCK)
    term[0], term[1:6], term[6] = 255, b"CD001", 1
    out += term
    out += path_l.ljust(BLOCK, b"\x00") + path_m.ljust(BLOCK, b"\x00")
    out += root_ext
    for ext in sub_exts:
        out += ext
    if joliet:
        out += _dir_extent(jroot_lba, jroot_lba, entries_for(None, True))
    for blob in blobs:
        out += blob
    return bytes(out)
