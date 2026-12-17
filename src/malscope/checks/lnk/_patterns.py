"""Pre-compiled, bounded patterns and constants of the LNK family (catalog 8.11)."""

from __future__ import annotations

import re
from typing import Final

_I: Final = re.IGNORECASE

#: LNK-002: whitespace used for argument padding (0x20, 0x09, 0x0A-0x0D).
PAD_CHARS: Final = " \t\n\v\f\r"
LEADING_PAD: Final = re.compile(r"[ \t\n\v\f\r]{1,65536}")

#: LNK-003: hidden-window arguments.
HIDDEN_ARGS: Final = {
    "LNK_HIDE_PS_W": re.compile(r"(?:^|\s)[-/]w(?:indowstyle)?\s+h", _I),
    "LNK_HIDE_MIN": re.compile(r"(?:^|\s)/min\b", _I),
    "LNK_HIDE_HEADLESS": re.compile(r"--headless\b", _I),
    "LNK_HIDE_VBHIDE": re.compile(r"\bvbHide\b", _I),
}

#: LNK-005: arguments that read the LNK file itself.
SELF_READ: Final = re.compile(
    r"\bfindstr\b|Get-Content[^\n]{0,200}-Tail|\btype\b|\.lnk\b[^\n]{0,200}(?:Seek|Skip|"
    r"ReadAllBytes)|(?:Seek|Skip|ReadAllBytes)[^\n]{0,200}\.lnk\b",
    _I,
)

#: LNK-004 (b): icons that imitate a document or folder application.
DOC_ICON_SHELL32_INDEXES: Final = frozenset({1, 3, 4, 70, 71, 134, 175, 267})
DOC_ICON_FILES: Final = frozenset(
    {"imageres.dll", "msedge.exe", "acrord32.exe", "winword.exe", "excel.exe"}
)
DOC_ICON_EXT: Final = frozenset({".pdf", ".docx", ".doc", ".xlsx", ".xls", ".ico"})

#: LNK-001: environment variable expansion for env-style targets.
ENV_VARS: Final = {
    "%comspec%": "C:\\Windows\\System32\\cmd.exe",
    "%systemroot%": "C:\\Windows",
    "%windir%": "C:\\Windows",
    "%programfiles%": "C:\\Program Files",
}
ENV_REF: Final = re.compile(r"%[A-Za-z_]{1,32}%")

#: Magics recognised in data appended to a LNK (LNK-005 escalation).
APPENDED_MAGICS: Final = (
    (b"MZ", "pe"),
    (b"PK\x03\x04", "zip"),
    (b"MSCF", "cab"),
    (b"Rar!", "rar"),
    (b"7z\xbc\xaf", "7z"),
    (b"\x1f\x8b", "gzip"),
    (b"#@~^", "encoded script"),
    (b"<script", "script"),
)
