"""PE-028: No Authenticode signature (catalog 8.3).

What: the security data directory is empty. Signature *validity* is not
checked in MVP (see PE-040).

Why: weak signal (CL 11.3: +5); catalog-signed system files also lack an
embedded signature (CL 3.7).

Severity: low.

FP: high (most open-source and in-house tools are unsigned).
"""

from __future__ import annotations

from malscope.checks.gen._base import ev, finish
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import EvidenceForm, ScoreCategory, Severity
from malscope.core.modelkeys import PE


@check(
    id="PE-028",
    title="No Authenticode signature",
    description="The PE carries no embedded Authenticode signature (CL 3.7).",
    recommendation="Weak signal; weigh it together with other findings.",
    applies_to=("pe_group",),
    default_severity=Severity.LOW,
    score_category=ScoreCategory.SIGNATURE,
    rule_ref="11.3/signature/unsigned",
    models=(PE,),
    checklist_ref="3.7",
)
def pe_unsigned(ctx: CheckContext) -> CheckOutcome:
    """Hit when the security directory is empty."""
    pe = ctx.model(PE)
    if pe.is_signed:
        return CheckOutcome.passed()
    return finish([ev(EvidenceForm.FIELD, "IMAGE_DIRECTORY_ENTRY_SECURITY size=0")])
