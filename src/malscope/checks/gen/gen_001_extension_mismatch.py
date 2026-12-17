"""GEN-001: Extension does not match the real type (catalog 8.1).

What: compares the claimed (last, lower-cased) extension with the set of real
types that may legitimately carry it (``.pdf -> {pdf}``, ``.doc -> {ole_office,
rtf, ooxml, html}`` ...). Files without an extension and extensions missing
from the table pass.

Why: content that differs from the declared type aims to deceive the user
(CL G3); a document-looking executable is a strong delivery indicator (AC-02).

Severity: medium; high when the real type is in ``EXEC_TYPES`` and the claimed
extension is in ``DOC_EXT`` (FR-27, deterministic, same-artifact condition).

FP: medium - ``.doc`` exported as RTF/HTML by old Office versions and mis-named
images; those combinations are either allowed by the table or stay medium.
"""

from __future__ import annotations

from typing import Final

from malscope.checks.gen._base import ev, finish
from malscope.checks.gen._names import (
    DOC_EXT,
    SYNTHETIC_NAME_DETAIL,
    last_ext,
    name_is_synthetic,
    raw_name,
)
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import EvidenceForm, ScoreCategory, Severity
from malscope.core.filetypes import EXEC_TYPES, GROUPS, FileType

_F = FileType
_SCRIPTS = GROUPS["script_real"]
_TEXTISH = frozenset({_F.TEXT}) | _SCRIPTS
_DOC = frozenset({_F.OLE_OFFICE, _F.RTF, _F.OOXML, _F.HTML})
_XLS = frozenset({_F.OLE_OFFICE, _F.OOXML, _F.HTML, _F.TEXT})
_ZIP = frozenset({_F.ZIP, _F.OOXML, _F.APK, _F.JAR})
_IMAGE = frozenset({_F.IMAGE})
_EXE = frozenset({_F.PE_EXE, _F.DOTNET})
_DLL = frozenset({_F.PE_DLL, _F.DOTNET})

#: Claimed extension -> real types allowed to carry it.
ALLOWED: Final[dict[str, frozenset[FileType]]] = {
    ".pdf": frozenset({_F.PDF}),
    ".doc": _DOC,
    ".dot": _DOC,
    ".docx": frozenset({_F.OOXML}),
    ".docm": frozenset({_F.OOXML}),
    ".dotx": frozenset({_F.OOXML}),
    ".dotm": frozenset({_F.OOXML}),
    ".xls": _XLS,
    ".xlsx": frozenset({_F.OOXML}),
    ".xlsm": frozenset({_F.OOXML}),
    ".xlsb": frozenset({_F.OOXML}),
    ".ppt": frozenset({_F.OLE_OFFICE}),
    ".pps": frozenset({_F.OLE_OFFICE}),
    ".pptx": frozenset({_F.OOXML}),
    ".pptm": frozenset({_F.OOXML}),
    ".ppsx": frozenset({_F.OOXML}),
    ".rtf": frozenset({_F.RTF}),
    ".txt": _TEXTISH,
    ".log": _TEXTISH,
    ".csv": _TEXTISH,
    ".md": _TEXTISH,
    ".json": _TEXTISH,
    ".jpg": _IMAGE,
    ".jpeg": _IMAGE,
    ".png": _IMAGE,
    ".gif": _IMAGE,
    ".bmp": _IMAGE,
    ".ico": _IMAGE,
    ".tif": _IMAGE,
    ".tiff": _IMAGE,
    ".webp": _IMAGE,
    ".zip": _ZIP,
    ".rar": frozenset({_F.RAR}),
    ".7z": frozenset({_F.SEVEN_Z}),
    ".gz": frozenset({_F.GZIP}),
    ".tgz": frozenset({_F.GZIP}),
    ".tar": frozenset({_F.TAR}),
    ".cab": frozenset({_F.CAB}),
    ".iso": frozenset({_F.ISO}),
    ".img": frozenset({_F.IMG, _F.ISO}),
    ".vhd": frozenset({_F.VHD}),
    ".vhdx": frozenset({_F.VHDX}),
    ".html": frozenset({_F.HTML, _F.SVG, _F.TEXT, _F.HTA}),
    ".htm": frozenset({_F.HTML, _F.SVG, _F.TEXT, _F.HTA}),
    ".svg": frozenset({_F.SVG, _F.HTML, _F.TEXT}),
    ".exe": _EXE,
    ".scr": _EXE,
    ".dll": _DLL,
    ".cpl": _DLL,
    ".ocx": _DLL,
    ".sys": frozenset({_F.PE_DRIVER, _F.PE_DLL}),
    ".lnk": frozenset({_F.LNK}),
    ".ps1": frozenset({_F.PS1, _F.TEXT}),
    ".vbs": frozenset({_F.VBS, _F.TEXT}),
    ".js": frozenset({_F.JS, _F.TEXT}),
    ".bat": frozenset({_F.BAT, _F.TEXT}),
    ".cmd": frozenset({_F.BAT, _F.TEXT}),
    ".hta": frozenset({_F.HTA, _F.HTML, _F.TEXT}),
    ".sh": frozenset({_F.SH, _F.TEXT}),
    ".py": frozenset({_F.PY, _F.TEXT}),
    ".php": frozenset({_F.PHP, _F.HTML, _F.TEXT}),
    ".msi": frozenset({_F.MSI, _F.OLE_OFFICE}),
    ".jar": frozenset({_F.JAR, _F.ZIP}),
    ".apk": frozenset({_F.APK, _F.ZIP}),
    ".eml": frozenset({_F.EML, _F.TEXT}),
    ".one": frozenset({_F.ONENOTE}),
}


@check(
    id="GEN-001",
    title="File extension does not match the real file type",
    description=(
        "The declared extension is not a valid container for the content-derived type, "
        "which indicates an attempt to disguise the file (CL G3, CL 3.3)."
    ),
    recommendation=(
        "Treat the file according to its real type; a document extension on executable "
        "content is a typical lure - do not open it outside an isolated environment."
    ),
    applies_to=("*",),
    default_severity=Severity.MEDIUM,
    score_category=ScoreCategory.DELIVERY,
    rule_ref="11.3/delivery/ext_mismatch",
    attack=("T1036.008",),
    checklist_ref="3.3",
)
def gen_extension_mismatch(ctx: CheckContext) -> CheckOutcome:
    """Hit if the claimed extension's allowed type set excludes the real type."""
    if name_is_synthetic(ctx):  # ANL-02: never on pipeline-made names
        return CheckOutcome.not_applicable(SYNTHETIC_NAME_DETAIL)
    claimed = last_ext(raw_name(ctx)) or ctx.claimed_extension
    if claimed is None or claimed not in ALLOWED:
        return CheckOutcome.passed()
    real = ctx.real_type
    if real in ALLOWED[claimed]:
        return CheckOutcome.passed()
    escalate = real in EXEC_TYPES and claimed in DOC_EXT
    return finish(
        [
            ev(
                EvidenceForm.FIELD,
                f"claimed={claimed}, real={real.value}",
                raises=escalate,
            )
        ],
        severity=Severity.HIGH if escalate else None,
        reason="executable real type behind a document extension" if escalate else None,
    )
