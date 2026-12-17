"""PE-019: Suspicious export names (catalog 8.3).

What: exports ``ReflectiveLoader`` (incl. ``?ReflectiveLoader@@`` and
``_ReflectiveLoader@``); ``DllRegisterServer`` with <= 3 exports in an unsigned
file; ``ServiceMain`` in an unsigned ``pe_dll``; a single export whose name
is random (``^[A-Za-z]{12,}$`` with vowel ratio < 20 %) or generic
(``Start|Run|Main|Entry|Init|Exec|Go|Load``); all exports pointing to the same
address (fake export table; needs ``PeExport.rva``).

Why: rundll32/regsvr32 loading and reflective DLL loading indicators
(CL 4.1, 6.7).

Severity: medium; high for ``ReflectiveLoader``.

FP: medium (COM servers export ``DllRegisterServer`` - hence the unsigned and
few-exports conditions).
"""

from __future__ import annotations

import re

from malscope.checks.gen._base import ev, finish
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import EvidenceForm, ScoreCategory, Severity
from malscope.core.filetypes import FileType
from malscope.core.modelkeys import PE

_RANDOM = re.compile(r"\A[A-Za-z]{12,64}\Z")
_GENERIC = re.compile(r"\A(?:Start|Run|Main|Entry|Init|Exec|Go|Load)\Z")


def is_random_name(name: str) -> bool:
    """Long letters-only name with a vowel ratio below 20 %."""
    if not _RANDOM.match(name):
        return False
    vowels = sum(c in "aeiouAEIOU" for c in name)
    return vowels / len(name) < 0.2


@check(
    id="PE-019",
    title="Suspicious export names",
    description=(
        "Export names indicate reflective loading, minimal rundll32/regsvr32 entry points "
        "or a fake export table (CL 4.1, 6.7)."
    ),
    recommendation="Inspect the exported entry points; ReflectiveLoader implies in-memory loading.",
    applies_to=("pe_dll", "pe_exe"),
    default_severity=Severity.MEDIUM,
    score_category=ScoreCategory.CAPABILITY,
    rule_ref="11.3/capability/injection_shellcode",
    attack=("T1620", "T1218.011"),
    models=(PE,),
    checklist_ref="4.1, 6.7",
)
def pe_suspicious_exports(ctx: CheckContext) -> CheckOutcome:
    """Evaluate export-name rules."""
    pe = ctx.model(PE)
    exports = [e for e in pe.exports if e.name]
    evidence = []
    reflective = False
    for e in exports:
        name = e.name or ""
        if "ReflectiveLoader" in name:
            reflective = True
            evidence.append(ev(EvidenceForm.EXPORT, name, raises=True))
        elif name == "DllRegisterServer" and len(pe.exports) <= 3 and not pe.is_signed:
            evidence.append(ev(EvidenceForm.EXPORT, f"{name} (<=3 exports, unsigned)"))
        elif name == "ServiceMain" and ctx.real_type is FileType.PE_DLL and not pe.is_signed:
            evidence.append(ev(EvidenceForm.EXPORT, f"{name} (unsigned service DLL)"))
    if len(pe.exports) == 1 and exports:
        name = exports[0].name or ""
        if is_random_name(name) or _GENERIC.match(name):
            evidence.append(ev(EvidenceForm.EXPORT, f"{name} (single export, random/generic name)"))
    rvas = {e.rva for e in pe.exports if e.rva is not None and not e.forwarder}
    if len(pe.exports) >= 3 and len(rvas) == 1 and all(e.rva is not None for e in pe.exports):
        evidence.append(
            ev(
                EvidenceForm.EXPORT,
                f"all {len(pe.exports)} exports point to RVA 0x{next(iter(rvas)):x}",
            )
        )
    return finish(
        evidence,
        severity=Severity.HIGH if reflective else None,
        reason="ReflectiveLoader export" if reflective else None,
    )
