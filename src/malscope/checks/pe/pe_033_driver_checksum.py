"""PE-033: Checksum mismatch (driver) (catalog 8.3).

What: ``OptionalHeader.CheckSum`` differs from the recomputed checksum
(``PeModel.computed_checksum``; passes when the analyzer could not compute
it). User-mode PEs are not covered (``CheckSum = 0`` is normal there, CL 4.1).

Why: drivers require a valid checksum; a mismatch indicates patching after
build.

Severity: medium.

FP: low.
"""

from __future__ import annotations

from malscope.checks.gen._base import ev, finish
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import EvidenceForm, ScoreCategory, Severity
from malscope.core.modelkeys import PE


@check(
    id="PE-033",
    title="Driver checksum mismatch",
    description=(
        "The driver's header checksum does not match its content, indicating " "patching (CL 4.1)."
    ),
    recommendation="Compare with the vendor's original driver; treat as tampered.",
    applies_to=("pe_driver",),
    default_severity=Severity.MEDIUM,
    score_category=ScoreCategory.STRUCTURE,
    models=(PE,),
    checklist_ref="4.1",
)
def pe_driver_checksum(ctx: CheckContext) -> CheckOutcome:
    """Hit when the stored checksum differs from the computed one."""
    pe = ctx.model(PE)
    if pe.computed_checksum is None or pe.checksum == pe.computed_checksum:
        return CheckOutcome.passed()
    return finish(
        [
            ev(
                EvidenceForm.FIELD,
                f"CheckSum=0x{pe.checksum:08x} computed=0x{pe.computed_checksum:08x}",
            )
        ]
    )
