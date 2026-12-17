"""PE-030: DllCharacteristics security flags missing (catalog 8.3).

What: ``DYNAMIC_BASE`` (0x40), ``NX_COMPAT`` (0x100), ``GUARD_CF`` (0x4000);
each missing flag is evidence.

Why: hand-crafted PE or special toolchain; normal for old compilers, anomalous
when a modern linker produced none of them (CL 4.1).

Severity: info; low when all three are missing and ``MajorLinkerVersion >= 11``
(``PeModel.linker_major``).

FP: high (info), medium (low).
"""

from __future__ import annotations

from malscope.checks.gen._base import ev, finish
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import EvidenceForm, ScoreCategory, Severity
from malscope.core.modelkeys import PE

FLAGS = (("DYNAMIC_BASE", 0x40), ("NX_COMPAT", 0x100), ("GUARD_CF", 0x4000))


@check(
    id="PE-030",
    title="Missing DllCharacteristics security flags",
    description="ASLR, DEP or CFG opt-in flags are missing from the optional header (CL 4.1).",
    recommendation="Context only; relevant when combined with a modern linker version.",
    applies_to=("pe_exe", "pe_dll"),
    default_severity=Severity.INFO,
    score_category=ScoreCategory.STRUCTURE,
    models=(PE,),
    checklist_ref="4.1",
)
def pe_missing_mitigations(ctx: CheckContext) -> CheckOutcome:
    """Hit on missing flags; escalate when all are missing with a modern linker."""
    pe = ctx.model(PE)
    missing = [name for name, bit in FLAGS if not pe.dll_characteristics & bit]
    if not missing:
        return CheckOutcome.passed()
    modern = pe.linker_major is not None and pe.linker_major >= 11
    escalate = len(missing) == len(FLAGS) and modern
    return finish(
        [ev(EvidenceForm.FIELD, f"DllCharacteristics lacks {m}", raises=escalate) for m in missing],
        severity=Severity.LOW if escalate else None,
        reason=f"all mitigations missing with linker {pe.linker_major}" if escalate else None,
    )
