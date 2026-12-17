"""Stub CMB check TSC-001: root-level chain over TST-001 findings in the subtree."""

from __future__ import annotations

from malscope.core import CheckOutcome, CorrelationContext, check
from malscope.core.enums import CheckScope, ScoreCategory, Severity


@check(
    id="TSC-001",
    title="EVIL somewhere below the root",
    description="Stub correlation check used by WP-1 tests.",
    recommendation="None (test).",
    applies_to=("*",),
    root_only=True,
    scope=CheckScope.CORRELATION,
    default_severity=Severity.HIGH,
    score_category=ScoreCategory.DELIVERY,
    checklist_ref="0.0",
)
def tsc_chain(ctx: CorrelationContext) -> CheckOutcome:
    """Hit citing every active TST-001 finding in the subtree."""
    found = ctx.active("TST-001", artifact_ids=ctx.subtree())
    return CheckOutcome.hit(ctx.cite(*found)) if found else CheckOutcome.passed()
