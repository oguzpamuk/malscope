"""GEN-014: EICAR test signature (catalog 8.1).

What: the standard 68-byte EICAR string anywhere in the artifact.

Why: EICAR is harmless but AV products flag it; reporting it distinguishes
pipeline tests and internal drills. Medium carries the "test file" context to
AI and analyst.

Severity: medium.

FP: none (detection is the purpose).
"""

from __future__ import annotations

from malscope.checks.gen._base import ev, finish, multi_find
from malscope.checks.gen._magic import EICAR
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import EvidenceForm, LocationKind, ScoreCategory, Severity


@check(
    id="GEN-014",
    title="EICAR anti-virus test signature",
    description=(
        "The standard EICAR test string is present; the file is an anti-virus test "
        "artefact rather than functional malware."
    ),
    recommendation="Confirm whether this is a planned test or drill file.",
    applies_to=("*",),
    default_severity=Severity.MEDIUM,
    score_category=ScoreCategory.META,
    checklist_ref="—",
)
def gen_eicar(ctx: CheckContext) -> CheckOutcome:
    """Hit on every EICAR occurrence (merged into one evidence item)."""
    offsets = multi_find(ctx.data, (EICAR,), budget=ctx.budget).get(EICAR, [])
    return finish(
        ev(
            EvidenceForm.STRING,
            "EICAR-STANDARD-ANTIVIRUS-TEST-FILE",
            offset=o,
            loc=LocationKind.OFFSET,
        )
        for o in offsets
    )
