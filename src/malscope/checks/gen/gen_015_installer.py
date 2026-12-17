"""GEN-015: Installer / SFX / packager trace (catalog 8.1).

What: byte signatures of NSIS, Inno Setup, 7-Zip SFX, WinRAR SFX,
InstallShield, PyInstaller cookie, py2exe ``PYTHONSCRIPT``, AutoIt
(``AU3!EA06/05``), Electron ``app.asar`` and Node SEA ``NODE_SEA_BLOB``; plus
the WiX burn ``.wixburn`` section and the shared ``ctx.features.installer``
feature. Evidence: packager name and offset.

Why: context only - it determines the analysis path (CL 5) and how GEN-007 /
GEN-009 / PE-024 / PE-026 interpret embedded content. No score contribution.

Severity: info.

FP: not applicable (info).
"""

from __future__ import annotations

from malscope.checks.gen._base import ev, finish, multi_find
from malscope.checks.gen._magic import INSTALLER_SIGNATURES
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import EvidenceForm, LocationKind, ScoreCategory, Severity
from malscope.core.filetypes import GROUPS
from malscope.core.modelkeys import PE


@check(
    id="GEN-015",
    title="Installer, SFX or packager detected",
    description=(
        "An installer, self-extractor or application packager signature was found; this "
        "is context that changes how embedded content should be interpreted (CL 4.13, 5)."
    ),
    recommendation="Use the packager-specific extraction tool before deeper analysis (CL 5).",
    applies_to=("pe_group", "elf", "macho", "zip"),
    default_severity=Severity.INFO,
    score_category=ScoreCategory.STRUCTURE,
    checklist_ref="4.13, 5",
)
def gen_installer(ctx: CheckContext) -> CheckOutcome:
    """Report every packager signature with its first offsets."""
    needles = tuple(dict.fromkeys(n for _, n in INSTALLER_SIGNATURES))
    found = multi_find(ctx.data, needles, budget=ctx.budget, max_hits=5)
    evidence = [
        ev(EvidenceForm.BYTES, f"packager={name}", offset=off, loc=LocationKind.OFFSET)
        for name, needle in INSTALLER_SIGNATURES
        for off in found.get(needle, ())
    ]
    if ctx.real_type in GROUPS["pe_group"]:
        pe = ctx.try_model(PE)
        for sec in pe.sections if pe is not None else ():
            if sec.name.rstrip("\x00") == ".wixburn":
                evidence.append(
                    ev(
                        EvidenceForm.SECTION,
                        "packager=WiX burn",
                        section=sec.name,
                        loc=LocationKind.PE_SECTION,
                    )
                )
    if ctx.features.installer:
        evidence.append(ev(EvidenceForm.FIELD, f"packager={ctx.features.installer}"))
    return finish(evidence)
