"""CL 3.3.1 magic signature table (data only; disk byte order).

Each row: ``(signature_id, offset, magic, FileType, subtype)``. ``offset = -1``
means "within the first 1024 bytes" (PDF), ``-2`` means "in the last 512
bytes" (VHD ``conectix``). Rows that need structural validation (MZ/PE,
CAFEBABE, OLE, PK, LNK, ISO) are handled by dedicated code in
:mod:`malscope.analyzers.typedetect`; the table still lists them so that
documentation, tests and the polyglot scanner share one source.
"""

from __future__ import annotations

from typing import Final, NamedTuple

from malscope.core.filetypes import FileType

__all__ = ["EMBEDDED_SCAN", "SIGNATURES", "Signature"]


class Signature(NamedTuple):
    """One magic row."""

    sig_id: str
    offset: int
    magic: bytes
    type: FileType
    subtype: str | None


_F = FileType

SIGNATURES: Final[tuple[Signature, ...]] = (
    Signature("mz", 0, b"MZ", _F.PE_EXE, None),
    Signature("elf", 0, b"\x7fELF", _F.ELF, None),
    Signature("macho64_le", 0, b"\xcf\xfa\xed\xfe", _F.MACHO, "macho64"),
    Signature("macho32_le", 0, b"\xce\xfa\xed\xfe", _F.MACHO, "macho32"),
    Signature("macho64_be", 0, b"\xfe\xed\xfa\xcf", _F.MACHO, "macho64_be"),
    Signature("macho32_be", 0, b"\xfe\xed\xfa\xce", _F.MACHO, "macho32_be"),
    Signature("cafebabe", 0, b"\xca\xfe\xba\xbe", _F.MACHO, "fat"),
    Signature("fat64", 0, b"\xca\xfe\xba\xbf", _F.MACHO, "fat64"),
    Signature("ole2", 0, b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", _F.OLE_OFFICE, None),
    Signature("zip", 0, b"PK\x03\x04", _F.ZIP, None),
    Signature("zip_empty", 0, b"PK\x05\x06", _F.ZIP, "empty"),
    Signature("zip_spanned", 0, b"PK\x07\x08", _F.ZIP, "spanned"),
    Signature("pdf", -1, b"%PDF", _F.PDF, None),
    Signature("rtf", 0, b"{\\rt", _F.RTF, None),
    Signature("onenote", 0, bytes.fromhex("e4525c7b8cd8a74daeb15378d02996d3"), _F.ONENOTE, None),
    Signature("lnk", 0, bytes.fromhex("4c0000000114020000000000c000000000000046"), _F.LNK, None),
    Signature("iso", 0x8001, b"CD001", _F.ISO, None),
    Signature("iso_8801", 0x8801, b"CD001", _F.ISO, None),
    Signature("iso_9001", 0x9001, b"CD001", _F.ISO, None),
    Signature("vhd", -2, b"conectix", _F.VHD, None),
    Signature("vhdx", 0, b"vhdxfile", _F.VHDX, None),
    Signature("rar5", 0, b"Rar!\x1a\x07\x01\x00", _F.RAR, "rar5"),
    Signature("rar4", 0, b"Rar!\x1a\x07\x00", _F.RAR, "rar4"),
    Signature("7z", 0, b"7z\xbc\xaf\x27\x1c", _F.SEVEN_Z, None),
    Signature("cab", 0, b"MSCF", _F.CAB, None),
    Signature("gzip", 0, b"\x1f\x8b", _F.GZIP, None),
    Signature("xz", 0, b"\xfd7zXZ\x00", _F.UNKNOWN, "xz"),
    Signature("bzip2", 0, b"BZh", _F.UNKNOWN, "bzip2"),
    Signature("tar", 0x101, b"ustar", _F.TAR, None),
    Signature("chm", 0, b"ITSF", _F.UNKNOWN, "chm"),
    Signature("dex", 0, b"dex\n0", _F.UNKNOWN, "dex"),
    Signature("xar", 0, b"xar!", _F.UNKNOWN, "xar"),
    Signature("applescript", 0, b"FasdUAS", _F.UNKNOWN, "applescript"),
    Signature("squashfs_le", 0, b"hsqs", _F.UNKNOWN, "squashfs"),
    Signature("squashfs_be", 0, b"sqsh", _F.UNKNOWN, "squashfs"),
    Signature("png", 0, b"\x89PNG\r\n\x1a\n", _F.IMAGE, "png"),
    Signature("jpeg", 0, b"\xff\xd8\xff", _F.IMAGE, "jpeg"),
    Signature("gif", 0, b"GIF8", _F.IMAGE, "gif"),
    Signature("bmp", 0, b"BM", _F.IMAGE, "bmp"),
    Signature("webp", 8, b"WEBP", _F.IMAGE, "webp"),
    Signature("ico", 0, b"\x00\x00\x01\x00", _F.IMAGE, "ico"),
)

#: Signatures searched at offset > 0 (GEN-007 / FR-09). Structural validation
#: for MZ, ELF and PK happens in :mod:`.polyglot`.
EMBEDDED_SCAN: Final[tuple[tuple[str, bytes, FileType], ...]] = (
    ("mz", b"MZ", _F.PE_EXE),
    ("elf", b"\x7fELF", _F.ELF),
    ("zip", b"PK\x03\x04", _F.ZIP),
    ("pdf", b"%PDF-1.", _F.PDF),
    ("ole2", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", _F.OLE_OFFICE),
    ("rar", b"Rar!\x1a\x07", _F.RAR),
    ("7z", b"7z\xbc\xaf\x27\x1c", _F.SEVEN_Z),
    ("cab", b"MSCF\x00\x00\x00\x00", _F.CAB),
    ("rtf", b"{\\rtf", _F.RTF),
    ("hta", b"<hta:application", _F.HTA),
)
