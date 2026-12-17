"""Entry-name analysis (SEC-21, owner WP-2).

Names that come from samples (archive entries, OLE streams, ISO files, PDF
``/F``, LNK targets) are **never** used as filesystem paths. This module only
*detects* traversal and deception indicators so checks (ARC-001/008,
GEN-002..005) can report them.
"""

from __future__ import annotations

import unicodedata
from dataclasses import dataclass, field
from typing import Final

from malscope.core.filetypes import GROUPS, FileType

__all__ = [
    "DOC_EXT",
    "EXEC_EXT",
    "EXTENSION_TYPES",
    "HIGH_RISK_EXT",
    "NameFlags",
    "analyze_entry_name",
    "extension_matches",
    "split_extensions",
]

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
#: Catalog 8.0 ``DOC_EXT``.
DOC_EXT: Final = frozenset(
    [
        ".pdf",
        ".doc",
        ".docx",
        ".docm",
        ".xls",
        ".xlsx",
        ".xlsm",
        ".ppt",
        ".pptx",
        ".rtf",
        ".txt",
        ".jpg",
        ".jpeg",
        ".png",
        ".gif",
        ".csv",
        ".zip",
        ".rar",
        ".7z",
        ".html",
        ".htm",
    ]
)
#: GEN-006 set.
HIGH_RISK_EXT: Final = frozenset(
    [
        ".scr",
        ".pif",
        ".com",
        ".cpl",
        ".hta",
        ".jse",
        ".vbe",
        ".wsf",
        ".wsh",
        ".sct",
        ".lnk",
        ".url",
        ".scf",
        ".library-ms",
        ".searchconnector-ms",
        ".msc",
        ".chm",
        ".one",
        ".xll",
        ".appinstaller",
        ".settingcontent-ms",
        ".application",
        ".gadget",
        ".reg",
        ".inf",
    ]
)

_F = FileType
_OFFICE = frozenset({_F.OLE_OFFICE, _F.OOXML})
_TEXTLIKE = frozenset({_F.TEXT}) | GROUPS["script_real"]
#: Extension -> real types considered consistent (GEN-001). Unknown ext -> no opinion.
EXTENSION_TYPES: Final[dict[str, frozenset[FileType]]] = {
    ".pdf": frozenset({_F.PDF}),
    ".doc": frozenset({_F.OLE_OFFICE, _F.RTF, _F.OOXML, _F.HTML}),
    ".dot": frozenset({_F.OLE_OFFICE, _F.RTF}),
    ".xls": frozenset({_F.OLE_OFFICE, _F.OOXML, _F.HTML}),
    ".ppt": frozenset({_F.OLE_OFFICE}),
    **{
        e: _OFFICE
        for e in (
            ".docx",
            ".docm",
            ".dotx",
            ".dotm",
            ".xlsx",
            ".xlsm",
            ".xlsb",
            ".pptx",
            ".pptm",
            ".ppsm",
            ".ppsx",
        )
    },
    ".rtf": frozenset({_F.RTF}),
    ".msg": frozenset({_F.OLE_OFFICE}),
    ".msi": frozenset({_F.MSI, _F.OLE_OFFICE}),
    ".jpg": frozenset({_F.IMAGE}),
    ".jpeg": frozenset({_F.IMAGE}),
    ".png": frozenset({_F.IMAGE}),
    ".gif": frozenset({_F.IMAGE}),
    ".bmp": frozenset({_F.IMAGE}),
    ".zip": frozenset({_F.ZIP, _F.OOXML, _F.JAR, _F.APK}),
    ".jar": frozenset({_F.JAR, _F.ZIP}),
    ".apk": frozenset({_F.APK, _F.ZIP}),
    ".rar": frozenset({_F.RAR}),
    ".7z": frozenset({_F.SEVEN_Z}),
    ".cab": frozenset({_F.CAB}),
    ".tar": frozenset({_F.TAR}),
    ".gz": frozenset({_F.GZIP}),
    ".tgz": frozenset({_F.GZIP}),
    ".iso": frozenset({_F.ISO}),
    ".img": frozenset({_F.IMG, _F.ISO}),
    ".vhd": frozenset({_F.VHD}),
    ".vhdx": frozenset({_F.VHDX}),
    ".txt": _TEXTLIKE,
    ".csv": frozenset({_F.TEXT}),
    ".log": frozenset({_F.TEXT}),
    ".html": frozenset({_F.HTML, _F.SVG}),
    ".htm": frozenset({_F.HTML}),
    ".svg": frozenset({_F.SVG}),
    ".hta": frozenset({_F.HTA, _F.HTML}),
    ".exe": GROUPS["pe_group"],
    ".dll": GROUPS["pe_group"],
    ".sys": GROUPS["pe_group"],
    ".scr": GROUPS["pe_group"],
    ".cpl": GROUPS["pe_group"],
    ".lnk": frozenset({_F.LNK}),
    ".one": frozenset({_F.ONENOTE}),
    ".eml": frozenset({_F.EML}),
    ".ps1": frozenset({_F.PS1, _F.TEXT}),
    ".vbs": frozenset({_F.VBS, _F.TEXT}),
    ".vbe": frozenset({_F.VBE, _F.TEXT}),
    ".js": frozenset({_F.JS, _F.TEXT}),
    ".jse": frozenset({_F.JSE, _F.TEXT}),
    ".bat": frozenset({_F.BAT, _F.TEXT}),
    ".cmd": frozenset({_F.BAT, _F.TEXT}),
    ".sh": frozenset({_F.SH, _F.TEXT}),
    ".py": frozenset({_F.PY, _F.TEXT}),
    ".php": frozenset({_F.PHP, _F.TEXT, _F.HTML}),
    ".url": frozenset({_F.URL}),
    ".scf": frozenset({_F.SCF}),
    ".library-ms": frozenset({_F.LIBRARY_MS}),
    ".searchconnector-ms": frozenset({_F.SEARCHCONNECTOR_MS}),
    ".msc": frozenset({_F.MSC}),
}

_BIDI: Final = frozenset([*range(0x202A, 0x202F), *range(0x2066, 0x206A)])
_ZERO_WIDTH: Final = frozenset([*range(0x200B, 0x2010), 0xFEFF, 0x00AD])
_PAD_CHARS: Final = frozenset(" \t_.　" + "".join(chr(c) for c in range(0x2000, 0x200B)))
_LATIN_LOOKALIKE_SCRIPTS: Final = ("CYRILLIC", "GREEK", "FULLWIDTH")


@dataclass(frozen=True, slots=True)
class NameFlags:
    """Indicators found in one sample-derived name (SEC-21).

    ``codes`` lists the set flags as stable strings (``traversal``,
    ``absolute``, ``drive_letter``, ``unc``, ``device_path``, ``nul_byte``,
    ``control_char``, ``ads``, ``trailing_space_dot``, ``bidi``,
    ``zero_width``, ``homoglyph_extension``, ``mixed_script``, ``too_long``,
    ``nfkc_changed``, ``double_extension``, ``space_padding``,
    ``exec_extension``).
    """

    display: str
    extensions: tuple[str, ...]
    codes: tuple[str, ...] = field(default=())

    def has(self, code: str) -> bool:
        """Return True if ``code`` is set."""
        return code in self.codes

    @property
    def is_traversal(self) -> bool:
        """``..`` component, absolute/drive/UNC/device path, or NUL byte (ARC-001)."""
        return any(
            c in self.codes
            for c in ("traversal", "absolute", "drive_letter", "unc", "device_path", "nul_byte")
        )

    @property
    def last_extension(self) -> str | None:
        """Lower-cased last extension with dot, or ``None``."""
        return self.extensions[-1] if self.extensions else None


def split_extensions(name: str) -> tuple[str, ...]:
    """Lower-cased extensions of the last path component (``a.pdf.exe`` -> ``.pdf``, ``.exe``)."""
    base = name.replace("\\", "/").rsplit("/", 1)[-1].rstrip(" .")
    parts = base.split(".")
    if len(parts) < 2:
        return ()
    return tuple("." + p.strip().lower() for p in parts[1:] if p.strip())


def _path_codes(text: str) -> list[str]:
    codes = []
    norm = text.replace("\\", "/")
    if any(part == ".." for part in norm.split("/")):
        codes.append("traversal")
    if text.startswith(("\\\\?\\", "\\\\.\\", "//?/")):
        codes.append("device_path")
    elif text.startswith(("\\\\", "//")):
        codes.append("unc")
    elif norm.startswith("/"):
        codes.append("absolute")
    if len(text) >= 2 and text[1] == ":" and text[0].isalpha():
        codes.append("drive_letter")
    elif ":" in text.replace("\\\\?\\", ""):
        codes.append("ads")
    last = norm.rsplit("/", 1)[-1]
    if last and last != last.rstrip(" ."):
        codes.append("trailing_space_dot")
    return codes


def _char_codes(text: str) -> list[str]:
    codes = []
    cps = {ord(c) for c in text}
    if 0 in cps:
        codes.append("nul_byte")
    if any((c < 0x20 and c != 0) or c == 0x7F or 0x80 <= c < 0xA0 for c in cps):
        codes.append("control_char")
    if cps & _BIDI:
        codes.append("bidi")
    if cps & _ZERO_WIDTH:
        codes.append("zero_width")
    return codes


def _script_of(ch: str) -> str:
    try:
        name = unicodedata.name(ch)
    except ValueError:
        return "UNKNOWN"
    for script in ("LATIN", *_LATIN_LOOKALIKE_SCRIPTS):
        if name.startswith(script):
            return script
    return "OTHER"


def _script_codes(text: str, exts: tuple[str, ...]) -> list[str]:
    codes = []
    last = exts[-1] if exts else ""
    if last and any(_script_of(c) in _LATIN_LOOKALIKE_SCRIPTS for c in last if c.isalpha()):
        codes.append("homoglyph_extension")
    for word in text.replace(".", " ").replace("_", " ").split():
        scripts = {_script_of(c) for c in word if c.isalpha()}
        if "LATIN" in scripts and scripts & set(_LATIN_LOOKALIKE_SCRIPTS):
            codes.append("mixed_script")
            break
    return codes


def _deception_codes(text: str, exts: tuple[str, ...]) -> list[str]:
    codes = []
    if len(exts) >= 2 and exts[-2] in DOC_EXT and exts[-1] != exts[-2]:
        codes.append("double_extension")
    base = text.replace("\\", "/").rsplit("/", 1)[-1]
    dot = base.rfind(".")
    run = 0
    for ch in reversed(base[:dot] if dot > 0 else ""):
        if ch not in _PAD_CHARS:
            break
        run += 1
    if run >= 5:
        codes.append("space_padding")
    nfkc_exts = split_extensions(unicodedata.normalize("NFKC", text))
    if (exts and exts[-1] in EXEC_EXT) or (nfkc_exts and nfkc_exts[-1] in EXEC_EXT):
        codes.append("exec_extension")
    return codes


def analyze_entry_name(raw: bytes | str, *, max_bytes: int = 4096) -> NameFlags:
    """Analyse a sample-derived name; never touches the filesystem.

    Args:
        raw: Raw name (bytes are decoded UTF-8 with ``surrogateescape``-free
            ``backslashreplace``, SEC-49).
        max_bytes: Names longer than this get ``too_long`` (SEC-10: 4096).
    """
    from malscope.safety.text import display_name

    raw_len = len(raw) if isinstance(raw, bytes) else len(raw.encode("utf-8", "surrogatepass"))
    text = raw.decode("utf-8", "backslashreplace") if isinstance(raw, bytes) else raw
    exts = split_extensions(text)
    codes = _path_codes(text) + _char_codes(text) + _script_codes(text, exts)
    codes += _deception_codes(text, exts)
    if raw_len > max_bytes:
        codes.append("too_long")
    if unicodedata.normalize("NFKC", text) != text:
        codes.append("nfkc_changed")
        nfkc = unicodedata.normalize("NFKC", text)
        codes += [c for c in _path_codes(nfkc) if c not in codes]
    return NameFlags(display=display_name(text), extensions=exts, codes=tuple(dict.fromkeys(codes)))


def extension_matches(extension: str | None, real_type: FileType) -> bool | None:
    """GEN-001 helper: ``None`` when the extension is unknown/absent, else consistency."""
    if not extension:
        return None
    allowed = EXTENSION_TYPES.get(extension.lower())
    if allowed is None:
        return None
    return real_type in allowed
