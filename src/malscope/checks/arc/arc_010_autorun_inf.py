"""ARC-010: autorun.inf at the container root (catalog 8.13).

What/why: an ``autorun.inf`` entry in the root directory signals an attempt at
automatic execution (ineffective on modern Windows, but shows intent). The
``open=``/``shellexecute=``/``icon=`` values are visible on the extracted child
(text view, STR checks).

Severity: medium.

FP: low-medium - old installation CD images.
"""

from __future__ import annotations

from malscope.checks.arc import _common as ac
from malscope.checks.scr import _common as cm
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import ScoreCategory, Severity
from malscope.core.modelkeys import ARCHIVE


@check(
    id="ARC-010",
    slug="ARC.CONTENT.AUTORUN_INF",
    title="autorun.inf in container root",
    description=(
        "The container root holds an autorun.inf file (automatic execution attempt). CL 4.11."
    ),
    recommendation="Review the open=/shellexecute= target referenced by autorun.inf.",
    applies_to=("diskimage", "archive"),
    default_severity=Severity.MEDIUM,
    score_category=ScoreCategory.DELIVERY,
    attack=("T1091",),
    models=(ARCHIVE,),
    checklist_ref="4.11",
)
def arc_autorun_inf(ctx: CheckContext) -> CheckOutcome:
    """Root-level autorun.inf entry."""
    listing = ctx.model(ARCHIVE)
    evidence = [
        ac.entry_evidence(e, listing.format)
        for e in ac.files(listing.entries)
        if ac.norm_path(e.name_display).lstrip("/").lower() == "autorun.inf"
    ]
    return cm.outcome(evidence, default=Severity.MEDIUM)
