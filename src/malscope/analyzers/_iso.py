"""Stdlib ISO 9660 + Joliet directory reader (SEC-48).

Directory extents are walked iteratively with a visited-extent set; a
revisited extent is recorded as the ``dir_loop`` defect (ST-14). Rock Ridge
symlinks are never followed (Rock Ridge is not interpreted at all).
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field

from malscope.analyzers._common import Buf, decode
from malscope.core.errors import ParseFailed
from malscope.safety.limits import Budget

__all__ = ["IsoEntry", "IsoImage", "read_iso"]

BLOCK = 2048
_MAX_DIRS = 10_000


@dataclass(frozen=True, slots=True)
class IsoEntry:
    """One file or directory record."""

    path: str
    lba: int
    size: int
    hidden: bool
    is_dir: bool
    raw_name: bytes


@dataclass(slots=True)
class IsoImage:
    """Views (``iso9660`` and optionally ``joliet``), volume info and defects."""

    views: dict[str, list[IsoEntry]] = field(default_factory=dict)
    volume_info: dict[str, str] = field(default_factory=dict)
    defects: list[str] = field(default_factory=list)
    truncated: bool = False


def _records(extent: bytes) -> list[tuple[bytes, int, int, int]]:
    out = []
    pos = 0
    while pos < len(extent):
        length = extent[pos]
        if length == 0:
            pos = (pos // BLOCK + 1) * BLOCK
            continue
        if length < 34 or pos + length > len(extent):
            break
        lba = struct.unpack_from("<I", extent, pos + 2)[0]
        size = struct.unpack_from("<I", extent, pos + 10)[0]
        flags = extent[pos + 25]
        nlen = extent[pos + 32]
        out.append((extent[pos + 33 : pos + 33 + nlen], lba, size, flags))
        pos += length
    return out


def _name(raw: bytes, joliet: bool) -> str:
    text = raw.decode("utf-16-be", "backslashreplace") if joliet else decode(raw, "latin-1")
    return text.split(";", 1)[0].rstrip(".") if not joliet else text.split(";", 1)[0]


def _walk(
    buf: Buf,
    root_lba: int,
    root_size: int,
    joliet: bool,
    img: IsoImage,
    budget: Budget,
    max_entries: int,
) -> list[IsoEntry]:
    out: list[IsoEntry] = []
    seen: set[int] = set()
    stack = [(root_lba, root_size, "")]
    while stack:
        budget.check()
        lba, size, prefix = stack.pop()
        if lba in seen:
            img.defects.append("dir_loop")
            continue
        if len(seen) >= _MAX_DIRS:
            img.truncated = True
            break
        seen.add(lba)
        extent = buf.clamped(lba * BLOCK, min(size, 16 * 1024 * 1024))
        for raw, rec_lba, rec_size, flags in _records(extent):
            if raw in (b"\x00", b"\x01"):
                continue
            path = f"{prefix}{_name(raw, joliet)}"
            is_dir = bool(flags & 2)
            out.append(IsoEntry(path, rec_lba, rec_size, bool(flags & 1), is_dir, raw))
            if len(out) >= max_entries:
                img.truncated = True
                return out
            if is_dir:
                stack.append((rec_lba, rec_size, path + "/"))
    return out


def _text(raw: bytes, joliet: bool) -> str:
    return (raw.decode("utf-16-be", "replace") if joliet else decode(raw, "latin-1")).strip(" \x00")


def read_iso(data: bytes | memoryview, budget: Budget, *, max_entries: int = 100_000) -> IsoImage:
    """Read volume descriptors and directory trees.

    Raises:
        ParseFailed: No primary volume descriptor.
    """
    buf = Buf(data, "iso")
    img = IsoImage()
    pvd = None
    for i in range(16, 16 + 64):
        desc = buf.clamped(i * BLOCK, BLOCK)
        if len(desc) < BLOCK or desc[1:6] != b"CD001":
            break
        if desc[0] == 1 and pvd is None:
            pvd = desc
        elif desc[0] == 2 and desc[88:90] == b"%/" and "joliet" not in img.views:
            root = desc[156:190]
            lba, size = struct.unpack_from("<I", root, 2)[0], struct.unpack_from("<I", root, 10)[0]
            img.views["joliet"] = _walk(buf, lba, size, True, img, budget, max_entries)
        elif desc[0] == 255:
            break
    if pvd is None:
        raise ParseFailed("iso", "no primary volume descriptor")
    root = pvd[156:190]
    lba, size = struct.unpack_from("<I", root, 2)[0], struct.unpack_from("<I", root, 10)[0]
    img.views = {"iso9660": _walk(buf, lba, size, False, img, budget, max_entries), **img.views}
    img.volume_info = {
        "system_id": _text(pvd[8:40], False),
        "volume_label": _text(pvd[40:72], False),
        "application_id": _text(pvd[574:702], False),
        "creation_date": _text(pvd[813:829], False),
    }
    img.defects = list(dict.fromkeys(img.defects))
    return img
