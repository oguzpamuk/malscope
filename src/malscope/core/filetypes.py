"""Real file type taxonomy (catalog section 6.1) and ``applies_to`` resolution.

Type detection (WP-2) always yields exactly one :class:`FileType` as the
*real* type of an artifact. Checks declare applicability with type ids, group
names (``pe_group``, ``office`` ...) or ``*``.
"""

from __future__ import annotations

from collections.abc import Iterable
from enum import StrEnum
from typing import Final

__all__ = [
    "ALL_TYPES",
    "EXEC_TYPES",
    "GROUPS",
    "TYPE_PACK_FAMILIES",
    "FileType",
    "resolve_applies_to",
]


class FileType(StrEnum):
    """Real (content-derived) artifact type ids."""

    PE_EXE = "pe_exe"
    PE_DLL = "pe_dll"
    PE_DRIVER = "pe_driver"
    DOTNET = "dotnet"
    ELF = "elf"
    MACHO = "macho"
    OLE_OFFICE = "ole_office"
    OOXML = "ooxml"
    RTF = "rtf"
    PDF = "pdf"
    ONENOTE = "onenote"
    LNK = "lnk"
    ZIP = "zip"
    RAR = "rar"
    SEVEN_Z = "7z"
    CAB = "cab"
    TAR = "tar"
    GZIP = "gzip"
    ISO = "iso"
    VHD = "vhd"
    VHDX = "vhdx"
    IMG = "img"
    PS1 = "ps1"
    VBS = "vbs"
    VBE = "vbe"
    JS = "js"
    JSE = "jse"
    BAT = "bat"
    HTA = "hta"
    WSF = "wsf"
    SCT = "sct"
    SH = "sh"
    PY = "py"
    PHP = "php"
    CMDLINE = "cmdline"
    HTML_SCRIPT = "html_script"
    PDF_JS = "pdf_js"
    VBA_SOURCE = "vba_source"
    HTML = "html"
    SVG = "svg"
    URL = "url"
    LIBRARY_MS = "library_ms"
    SEARCHCONNECTOR_MS = "searchconnector_ms"
    SCF = "scf"
    MSC = "msc"
    MSI = "msi"
    EML = "eml"
    APK = "apk"
    JAR = "jar"
    IMAGE = "image"
    TEXT = "text"
    UNKNOWN = "unknown"


ALL_TYPES: Final[frozenset[FileType]] = frozenset(FileType)

_F = FileType

GROUPS: Final[dict[str, frozenset[FileType]]] = {
    "pe_group": frozenset({_F.PE_EXE, _F.PE_DLL, _F.PE_DRIVER, _F.DOTNET}),
    "office": frozenset({_F.OLE_OFFICE, _F.OOXML}),
    "archive": frozenset({_F.ZIP, _F.RAR, _F.SEVEN_Z, _F.CAB, _F.TAR, _F.GZIP}),
    "diskimage": frozenset({_F.ISO, _F.VHD, _F.VHDX, _F.IMG}),
    "script_group": frozenset(
        {
            _F.PS1,
            _F.VBS,
            _F.VBE,
            _F.JS,
            _F.JSE,
            _F.BAT,
            _F.HTA,
            _F.WSF,
            _F.SCT,
            _F.SH,
            _F.PY,
            _F.PHP,
            _F.CMDLINE,
            _F.HTML_SCRIPT,
            _F.PDF_JS,
        }
    ),
    "script_real": frozenset(
        {
            _F.PS1,
            _F.VBS,
            _F.VBE,
            _F.JS,
            _F.JSE,
            _F.BAT,
            _F.HTA,
            _F.WSF,
            _F.SCT,
            _F.SH,
            _F.PY,
            _F.PHP,
        }
    ),
    "script_virtual": frozenset({_F.CMDLINE, _F.HTML_SCRIPT, _F.PDF_JS}),
    "markup": frozenset({_F.HTML, _F.SVG}),
    "winshortcut": frozenset({_F.URL, _F.LIBRARY_MS, _F.SEARCHCONNECTOR_MS, _F.SCF, _F.MSC}),
}

#: Catalog "EXEC_TYPES" (catalog 8.0, common definitions).
EXEC_TYPES: Final[frozenset[FileType]] = (
    GROUPS["pe_group"]
    | {_F.ELF, _F.MACHO, _F.MSI, _F.LNK, _F.JAR, _F.APK}
    | GROUPS["script_real"]
    | {_F.URL, _F.SCF, _F.LIBRARY_MS, _F.SEARCHCONNECTOR_MS, _F.MSC, _F.ONENOTE}
)

#: Type -> family whose type-specific pack covers it (used by GEN-021, FR-23).
TYPE_PACK_FAMILIES: Final[dict[FileType, str]] = {
    **{t: "PE" for t in GROUPS["pe_group"]},
    _F.DOTNET: "NET",
    _F.ELF: "ELF",
    _F.MACHO: "MAC",
    _F.OLE_OFFICE: "OFF",
    _F.OOXML: "OFF",
    _F.VBA_SOURCE: "OFF",
    _F.RTF: "RTF",
    _F.PDF: "PDF",
    _F.ONENOTE: "ONE",
    _F.LNK: "LNK",
    **{t: "SCR" for t in GROUPS["script_group"]},
    **{t: "ARC" for t in GROUPS["archive"] | GROUPS["diskimage"]},
    _F.HTML: "HTM",
    _F.SVG: "HTM",
    **{t: "WIN" for t in GROUPS["winshortcut"]},
    _F.MSI: "MSI",
    _F.EML: "EML",
    _F.APK: "APK",
    _F.JAR: "JAR",
}


def resolve_applies_to(tokens: Iterable[str]) -> frozenset[FileType]:
    """Expand ``applies_to`` tokens into a set of real types.

    Tokens: ``*`` (all types), a group name from :data:`GROUPS`, a
    :class:`FileType` value, or ``!<token>`` to exclude (applied after includes).

    Raises:
        ValueError: On an unknown token, so typos fail at registration time.
    """
    include: set[FileType] = set()
    exclude: set[FileType] = set()
    for raw in tokens:
        negate = raw.startswith("!")
        token = raw[1:] if negate else raw
        target = exclude if negate else include
        if token == "*":  # noqa: S105 - type token, not a password
            target.update(ALL_TYPES)
        elif token in GROUPS:
            target.update(GROUPS[token])
        else:
            try:
                target.add(FileType(token))
            except ValueError as exc:
                raise ValueError(f"unknown applies_to token: {raw!r}") from exc
    return frozenset(include - exclude)
