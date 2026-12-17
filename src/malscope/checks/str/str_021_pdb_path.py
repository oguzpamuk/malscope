r"""STR-021: PDB path and suspicious project name (catalog 8.2).

What: for PE the CodeView ``RSDS`` PDB path from the parsed model
(``PeModel.pdb_path``); otherwise (and additionally) ``[A-Za-z]:\...\x.pdb``
strings. User names are masked (``C:\Users\<user>\...``). Suspicious words with
word boundaries: rat, stealer, grabber, loader, dropper, crypter,
inject(or), payload, shellcode, keylog, ransom, bypass, uac, exploit,
backdoor, bot, stub, fud, rootkit.

Why: a PDB path is a clustering pivot (info); an explicitly malicious project
name reflects developer intent (medium). It can be faked (CL 6.11), hence not
high.

Severity: info; medium when a suspicious keyword is present.

FP: low (security research tools; "bot" in chat bots).
"""

from __future__ import annotations

import re
from typing import Final

from malscope.checks.gen._base import ev, finish
from malscope.checks.gen._text import hit_evidence, search_all, text_index
from malscope.checks.str import _patterns as sp
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import EvidenceForm, EvidenceKind, ScoreCategory, Severity
from malscope.core.filetypes import GROUPS
from malscope.core.modelkeys import PE, TEXT
from malscope.core.models import Evidence

_USER: Final = re.compile(r"(?i)(\\(?:Users|Documents and Settings)\\)[^\\]{1,64}\\")


def mask_user(path: str) -> str:
    """Mask the user-name component of a Windows profile path."""
    return _USER.sub(r"\1<user>\\", path)


def _suspicious(path: str) -> bool:
    return sp.PDB_SUSPICIOUS.search(re.sub(r"[_\-.\\/]", " ", path)) is not None


@check(
    id="STR-021",
    title="PDB path (suspicious project name)",
    description=(
        "A debug-symbol (PDB) path is embedded; it is a clustering pivot and may reveal a "
        "malicious project name (CL 3.5, 4.1)."
    ),
    recommendation="Use the PDB path as a pivot in threat intelligence; do not trust it blindly.",
    applies_to=("pe_group", "elf"),
    default_severity=Severity.INFO,
    score_category=ScoreCategory.META,
    models=(TEXT,),
    checklist_ref="3.5, 4.1",
)
def str_pdb_path(ctx: CheckContext) -> CheckOutcome:
    """Report PDB paths; escalate on suspicious project keywords."""
    evidence: list[Evidence] = []
    escalate = False
    pe = ctx.try_model(PE) if ctx.real_type in GROUPS["pe_group"] else None
    if pe is not None and pe.pdb_path:
        raises = _suspicious(pe.pdb_path)
        escalate |= raises
        evidence.append(
            ev(
                EvidenceForm.FIELD,
                f"CodeView PDB: {mask_user(pe.pdb_path)}",
                kind=EvidenceKind.STATIC_STRUCTURE,
                raises=raises,
            )
        )
    idx = text_index(ctx.model(TEXT))
    for h in search_all(idx, (sp.PDB_PATH,), ctx):
        raises = _suspicious(h.value)
        escalate |= raises
        evidence.append(hit_evidence(idx, h, ctx, value=mask_user(h.value), raises=raises))
    return finish(
        evidence,
        severity=Severity.MEDIUM if escalate else None,
        reason="PDB path contains a malicious project keyword" if escalate else None,
    )
