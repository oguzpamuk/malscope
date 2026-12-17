"""Magic-number sniffing and lightweight header validation (fixed-offset reads only).

These helpers never walk a format: they read a handful of bytes at fixed
offsets through :class:`~malscope.core.context.ByteView` to confirm that a
signature found at some offset is a plausible header (catalog GEN-007/009).
"""

from __future__ import annotations

import struct
from typing import Final

from malscope.core.context import ByteView
from malscope.core.filetypes import EXEC_TYPES, FileType

__all__ = [
    "ARCHIVE_KINDS",
    "DOS_STUB",
    "EICAR",
    "EXEC_EXT",
    "EXEC_KINDS",
    "INSTALLER_SIGNATURES",
    "OLE_MAGIC",
    "is_exec_or_archive_type",
    "sniff",
    "valid_elf_at",
    "valid_lfh_at",
    "valid_macho_at",
    "valid_pe_at",
    "zip_entry_name_at",
]

OLE_MAGIC: Final = bytes.fromhex("d0cf11e0a1b11ae1")
DOS_STUB: Final = b"This program cannot be run in DOS mode"
EICAR: Final = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"

#: Catalog 8.0 ``EXEC_EXT``.
EXEC_EXT: Final = frozenset(
    [
        ".exe",
        ".dll",
        ".scr",
        ".pif",
        ".com",
        ".cpl",
        ".msi",
        ".msp",
        ".lnk",
        ".hta",
        ".js",
        ".jse",
        ".vbs",
        ".vbe",
        ".wsf",
        ".wsh",
        ".wsc",
        ".sct",
        ".ps1",
        ".psm1",
        ".bat",
        ".cmd",
        ".jar",
        ".reg",
        ".url",
        ".library-ms",
        ".searchconnector-ms",
        ".scf",
        ".msc",
        ".chm",
        ".iso",
        ".img",
        ".vhd",
        ".vhdx",
        ".one",
        ".xll",
        ".application",
        ".appref-ms",
        ".appx",
        ".msix",
        ".appinstaller",
        ".settingcontent-ms",
        ".inf",
        ".gadget",
    ]
)

#: Sniffed kinds that are executable code containers.
EXEC_KINDS: Final = frozenset({"pe", "elf", "macho", "hta", "ole"})
#: Sniffed kinds that are archives.
ARCHIVE_KINDS: Final = frozenset({"zip", "rar", "7z", "cab", "gzip"})

#: (packer name, needle) for GEN-015 / PE-026 / PE-034.
INSTALLER_SIGNATURES: Final[tuple[tuple[str, bytes], ...]] = (
    ("NSIS", b"\xef\xbe\xad\xdeNullsoftInst"),
    ("Inno Setup", b"Inno Setup Setup Data"),
    ("Inno Setup", b"rDlPtS"),
    ("7-Zip SFX", b";!@Install@!UTF-8!"),
    ("WinRAR SFX", b"WinRAR SFX"),
    ("InstallShield", b"InstallShield"),
    ("PyInstaller", b"MEI\x0c\x0b\x0a\x0b\x0e"),
    ("py2exe", b"PYTHONSCRIPT"),
    ("AutoIt", b"AU3!EA06"),
    ("AutoIt", b"AU3!EA05"),
    ("Electron", b"app.asar"),
    ("Node SEA", b"NODE_SEA_BLOB"),
)


def valid_pe_at(
    view: ByteView, off: int, *, min_lfanew: int = 0x40, max_lfanew: int = 0x400
) -> bool:
    """Return True if a DOS header at ``off`` points to a ``PE`` signature."""
    if view.read(off, 2) != b"MZ":
        return False
    raw = view.read(off + 0x3C, 4)
    if len(raw) != 4:
        return False
    lfanew = struct.unpack("<I", raw)[0]
    if not min_lfanew <= lfanew <= max_lfanew:
        return False
    return view.read(off + lfanew, 4) == b"PE\x00\x00"


def valid_elf_at(view: ByteView, off: int) -> bool:
    """Return True for an ELF magic with a valid class, data and version byte."""
    head = view.read(off, 7)
    return (
        len(head) == 7
        and head[:4] == b"\x7fELF"
        and head[4] in (1, 2)
        and head[5] in (1, 2)
        and head[6] == 1
    )


def valid_lfh_at(view: ByteView, off: int) -> bool:
    """Return True for a plausible ZIP local file header (version <= 63, name 1..1024)."""
    head = view.read(off, 30)
    if len(head) != 30 or head[:4] != b"PK\x03\x04":
        return False
    version = head[4]
    name_len = struct.unpack("<H", head[26:28])[0]
    return version <= 63 and 0 < name_len <= 1024


def zip_entry_name_at(view: ByteView, off: int) -> str | None:
    """Return the entry name of a ZIP local file header at ``off`` (display form)."""
    if not valid_lfh_at(view, off):
        return None
    name_len = struct.unpack("<H", view.read(off + 26, 2))[0]
    return view.read(off + 30, name_len).decode("utf-8", "backslashreplace")


def valid_macho_at(view: ByteView, off: int) -> bool:
    """Return True for a thin Mach-O header with a plausible file type and command count."""
    head = view.read(off, 28)
    if len(head) != 28 or head[:4] not in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe"):
        return False
    filetype, ncmds = struct.unpack("<II", head[12:20])
    return bool(1 <= filetype <= 12) and 0 < int(ncmds) <= 512


def sniff(head: bytes) -> str | None:
    """Return a coarse kind for the first bytes of a blob (``pe``, ``zip`` ...)."""
    view = ByteView(head)
    kind: str | None = None
    if head[:2] == b"MZ":
        kind = "pe" if valid_pe_at(view, 0) else "mz"
    elif valid_elf_at(view, 0):
        kind = "elf"
    elif valid_macho_at(view, 0):
        kind = "macho"
    else:
        kind = _sniff_simple(head)
    return kind


_SIMPLE: Final[tuple[tuple[bytes, str], ...]] = (
    (b"PK\x03\x04", "zip"),
    (b"Rar!\x1a\x07", "rar"),
    (b"7z\xbc\xaf\x27\x1c", "7z"),
    (b"MSCF\x00\x00\x00\x00", "cab"),
    (b"\x1f\x8b\x08", "gzip"),
    (OLE_MAGIC, "ole"),
    (b"%PDF-", "pdf"),
    (b"{\\rt", "rtf"),
    (b"\x89PNG\r\n\x1a\n", "image"),
    (b"\xff\xd8\xff", "image"),
    (b"GIF87a", "image"),
    (b"GIF89a", "image"),
    (b"BM", "image"),
    (b"\x00\x00\x01\x00", "image"),
    (b"RIFF", "media"),
    (b"ID3", "media"),
    (b"OggS", "media"),
    (b"fLaC", "media"),
)


def _sniff_simple(head: bytes) -> str | None:
    for magic, kind in _SIMPLE:
        if head.startswith(magic):
            return kind
    if head[:2] in (b"\x78\x9c", b"\x78\xda", b"\x78\x01"):
        return "zlib"
    lowered = head[:4096].lower()
    if b"<hta:application" in lowered:
        return "hta"
    return None


def is_exec_or_archive_type(real_type: FileType) -> bool:
    """Return True for ``EXEC_TYPES`` and archive/disk-image types."""
    archive_like = {
        FileType.ZIP,
        FileType.RAR,
        FileType.SEVEN_Z,
        FileType.CAB,
        FileType.TAR,
        FileType.GZIP,
        FileType.ISO,
        FileType.VHD,
        FileType.VHDX,
        FileType.IMG,
    }
    return real_type in EXEC_TYPES or real_type in archive_like
