"""Content-based type detection (FR-06..FR-10, CAT 6.1/6.2, CL 3.3.1/3.3.2).

Entry point: :func:`detect` (implements :class:`~malscope.analyzers.base.TypeDetector`).
Order: type hint -> structural magics (PE, OLE, ZIP sub-type, CAFEBABE ...) ->
magic table -> text heuristics (XML root, HTML, shortcuts, EML, script
scoring) -> ``text`` / ``unknown``. A polyglot scan fills ``secondary_types``.
The display name only fills ``claimed_extension`` and breaks script ties
(FR-02); it never decides a binary type.
"""

from __future__ import annotations

import re
import struct

from malscope.analyzers._cfb import CFB_MAGIC, Cfb
from malscope.analyzers._zipdir import read_zip_directory
from malscope.analyzers.typedetect.magic import SIGNATURES, Signature
from malscope.analyzers.typedetect.ole_subtype import classify_cfb
from malscope.analyzers.typedetect.polyglot import scan_embedded, valid_pe_at
from malscope.analyzers.typedetect.script_lang import score_script
from malscope.analyzers.typedetect.zip_subtype import classify_zip_names
from malscope.core.context import ByteView
from malscope.core.enums import FindingConfidence
from malscope.core.errors import BudgetExceeded, ModelUnavailable
from malscope.core.filetypes import FileType
from malscope.core.models import TypeInfo
from malscope.safety.limits import Budget
from malscope.safety.names import split_extensions

__all__ = ["classify_pe", "decode_text_head", "detect", "xml_root_name"]

_F = FileType
_HIGH, _MED, _LOW = FindingConfidence.HIGH, FindingConfidence.MEDIUM, FindingConfidence.LOW
_TEXT_HEAD = 65536
_XML_ROOT = re.compile(r"<([A-Za-z_][\w:.-]{0,64})[\s/>]")
_EML_HEADERS = re.compile(
    r"^(?:From|To|Subject|Date|Received|MIME-Version|Message-ID|Return-Path):",
    re.MULTILINE | re.IGNORECASE,
)
_XML_ROOTS: dict[str, FileType] = {
    "svg": _F.SVG,
    "mmc_consolefile": _F.MSC,
    "librarydescription": _F.LIBRARY_MS,
    "searchconnectordescription": _F.SEARCHCONNECTOR_MS,
    "html": _F.HTML,
    "job": _F.WSF,
    "package": _F.WSF,
    "scriptlet": _F.SCT,
}


def classify_pe(data: ByteView) -> tuple[FileType, str] | None:
    """Return ``(pe type, pe32|pe32+)`` if ``data`` is a structurally valid PE."""
    hdr = data.read(0, 0x40)
    if len(hdr) < 0x40 or hdr[:2] != b"MZ":
        return None
    (lfanew,) = struct.unpack_from("<I", hdr, 0x3C)
    nt = data.read(lfanew, 24 + 96 + 128)
    if lfanew > 0x10000000 or len(nt) < 24 + 2 or nt[:4] != b"PE\x00\x00":
        return None
    chars = struct.unpack_from("<H", nt, 22)[0]
    magic = struct.unpack_from("<H", nt, 24)[0]
    is64 = magic == 0x20B
    sub_off = 24 + 68
    subsystem = struct.unpack_from("<H", nt, sub_off)[0] if len(nt) >= sub_off + 2 else 0
    dd = 24 + (112 if is64 else 96) + 14 * 8
    clr = struct.unpack_from("<II", nt, dd) if len(nt) >= dd + 8 else (0, 0)
    sub = "pe32+" if is64 else "pe32"
    if clr[0] and clr[1]:
        return _F.DOTNET, sub
    if subsystem == 1:
        return _F.PE_DRIVER, sub
    return (_F.PE_DLL if chars & 0x2000 else _F.PE_EXE), sub


def _cafebabe(data: ByteView) -> tuple[FileType, str]:
    """Fat Mach-O (small arch count) vs. a single Java class file.

    A ``.class`` file is not a ZIP container: typing it ``jar`` made every
    ARCHIVE-model check ``parse_failed`` (BUG-10). There is no class-file
    type in the taxonomy, so it is ``unknown/java_class`` (generic GEN/STR
    checks only).
    """
    raw = data.read(4, 4)
    if len(raw) == 4 and struct.unpack(">I", raw)[0] < 20:
        return _F.MACHO, "fat"
    major = struct.unpack(">H", data.read(6, 2))[0] if data.size >= 8 else 0
    return (_F.UNKNOWN, "java_class") if major >= 45 else (_F.MACHO, "fat")


def _structural(data: ByteView, budget: Budget) -> tuple[FileType, str | None, str] | None:
    head = data.read(0, 8)
    if head[:2] == b"MZ":
        pe = classify_pe(data)
        if pe is not None:
            return pe[0], pe[1], "mz_pe"
    if head[:4] == b"\xca\xfe\xba\xbe":
        t, s = _cafebabe(data)
        return t, s, "cafebabe"
    if head == CFB_MAGIC:
        try:
            t, s = classify_cfb(Cfb.parse(data.buffer(), budget=budget, max_stream=1 << 20))
        except ModelUnavailable:
            return _F.OLE_OFFICE, "corrupt", "ole2"
        return t, s, "ole2"
    if head[:4] in (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"):
        try:
            zd = read_zip_directory(data.buffer(), max_entries=100_000)
        except ModelUnavailable:
            return _F.ZIP, "corrupt", "zip"
        zt, zs = classify_zip_names([e.name for e in zd.entries])
        return zt, zs, "zip"
    return None


def _sig_matches(sig: Signature, data: ByteView) -> bool:
    if sig.offset == -1:
        return data.find(sig.magic, 0, 1024 + len(sig.magic)) >= 0
    if sig.offset == -2:
        return sig.magic in data.tail(512)
    return data.read(sig.offset, len(sig.magic)) == sig.magic


def _img(data: ByteView) -> bool:
    boot = data.read(0, 512)
    return (
        len(boot) == 512
        and boot[510:512] == b"\x55\xaa"
        and (boot[3:11] in (b"NTFS    ", b"MSDOS5.0", b"EXFAT   ") or b"FAT" in boot[0x36:0x5A])
    )


def decode_text_head(data: ByteView, n: int = _TEXT_HEAD) -> tuple[str, str, float]:
    """Decode the first ``n`` bytes by BOM/heuristic; returns ``(text, encoding, printable)``."""
    raw = data.read(0, n)
    if raw.startswith(b"\xef\xbb\xbf"):
        enc, body = "utf-8", raw[3:]
    elif raw.startswith(b"\xff\xfe"):
        enc, body = "utf-16-le", raw[2:]
    elif raw.startswith(b"\xfe\xff"):
        enc, body = "utf-16-be", raw[2:]
    elif len(raw) >= 4 and raw[1] == 0 and raw[3] == 0 and raw[0] != 0:
        enc, body = "utf-16-le", raw
    else:
        enc, body = "utf-8", raw
    text = body.decode(enc, "replace")
    if enc == "utf-8" and text.count("�") > len(text) // 50:
        enc, text = "cp1252", body.decode("cp1252", "replace")
    if not text:
        return "", enc, 0.0
    printable = sum(1 for c in text if c.isprintable() or c in "\r\n\t\f\x1a")
    return text, enc, printable / len(text)


def xml_root_name(text: str) -> str | None:
    """Return the lower-cased local name of the first element (after prolog/comments)."""
    pos = 0
    for _ in range(64):
        m = _XML_ROOT.search(text, pos)
        if m is None:
            return None
        name = m.group(1)
        if not name.startswith(("!", "?")):
            return name.rsplit(":", 1)[-1].lower()
        pos = m.end()
    return None


def _text_type(text: str, ext: str | None) -> tuple[FileType, str | None, FindingConfidence, str]:
    stripped = text.lstrip("﻿ \t\r\n")
    low = stripped[:4096].lower()
    if low.startswith("[internetshortcut]"):
        return _F.URL, None, _HIGH, "url_section"
    if low.startswith("[shell]"):
        return _F.SCF, None, _HIGH, "scf_section"
    lang, conf, _scores = score_script(stripped, ext)
    if lang in (_F.HTA, _F.SCT, _F.WSF, _F.PHP, _F.VBE, _F.JSE) or (
        lang is not None and conf == "high" and stripped.startswith("#!")
    ):
        return lang, None, _HIGH, "script_definitive"
    if low.startswith("<?xml") or low.startswith("<"):
        root = xml_root_name(stripped[:4096])
        if root in _XML_ROOTS:
            return _XML_ROOTS[root], None, _HIGH, "xml_root"
    if "<!doctype html" in low[:1024] or "<html" in low or "<svg" in low[:1024]:
        return (
            (_F.SVG if "<svg" in low[:1024] and "<html" not in low else _F.HTML),
            None,
            _MED,
            "markup",
        )
    if len(_EML_HEADERS.findall(stripped[:4096])) >= 3:
        return _F.EML, None, _MED, "rfc5322_headers"
    if lang is not None:
        return lang, None, _HIGH if conf == "high" else _MED, "script_score"
    return _F.TEXT, None, _MED, "printable"


def _base_type(
    data: ByteView, ext: str | None, budget: Budget
) -> tuple[FileType, str | None, FindingConfidence, str]:
    structural = _structural(data, budget)
    if structural is not None:
        return structural[0], structural[1], _HIGH, structural[2]
    ordered = sorted(SIGNATURES, key=lambda sg: sg.offset < 0)  # exact offsets before windows
    for sig in ordered:
        if sig.sig_id in ("mz", "ole2", "zip", "cafebabe"):
            continue
        if _sig_matches(sig, data):
            if sig.sig_id == "lnk" or sig.offset != 0 or len(sig.magic) >= 4:
                return sig.type, sig.subtype, _HIGH, sig.sig_id
            return sig.type, sig.subtype, _MED, sig.sig_id
    if _img(data):
        return _F.IMG, None, _MED, "mbr_fs"
    if data.size == 0:
        return _F.UNKNOWN, "empty", _LOW, "empty"
    text, _enc, ratio = decode_text_head(data)
    if ratio > 0.95:
        return _text_type(text, ext)
    return _F.UNKNOWN, None, _LOW, "no_signature"


def detect(
    data: ByteView,
    display_name: str,
    type_hint: FileType | None,
    budget: Budget,
) -> TypeInfo:
    """Detect the real type of ``data`` (see module docstring)."""
    exts = split_extensions(display_name)
    ext = exts[-1] if exts else None
    if type_hint is not None:
        return TypeInfo(type_hint, _HIGH, claimed_extension=ext, reasons=("type_hint",))
    try:
        real, subtype, conf, reason = _base_type(data, ext, budget)
    except BudgetExceeded:
        raise
    except (ValueError, struct.error, IndexError, UnicodeError):
        real, subtype, conf, reason = _F.UNKNOWN, None, _LOW, "detect_error"
    secondary = scan_embedded(data, real, budget) if real is not _F.UNKNOWN or data.size else ()
    if (
        real is _F.UNKNOWN
        and secondary
        and secondary[0].type in (_F.PE_EXE,)
        and valid_pe_at(data, secondary[0].offset)
    ):
        reason = "embedded_pe_only"
    return TypeInfo(
        real_type=real,
        confidence=conf,
        subtype=subtype,
        claimed_extension=ext,
        secondary_types=secondary,
        reasons=(reason,),
    )
