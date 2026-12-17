"""GEN-022: Analysis limit reached (catalog 8.1, PRD NFR-03 ``limit_reached``).

What: any NFR-03 limit enforced on this artifact (root size, depth, children,
total unpacked bytes, root time ...; ``ctx.features.limit_events``) or a root
truncated to the size limit (``artifact.truncated``). Evidence: limit name,
threshold and observed value.

Why: declares loss of visibility; size-driven padding suspicion is assessed
separately by GEN-013.

Severity: info.

FP: not applicable.
"""

from __future__ import annotations

from malscope.checks.gen._base import ev, finish
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import EvidenceForm, ScoreCategory, Severity


@check(
    id="GEN-022",
    title="Analysis limit reached",
    description=(
        "A resource limit was enforced while analysing this artifact, so part of its "
        "content was not analysed (PRD NFR-03)."
    ),
    recommendation="Re-run with higher limits in an isolated environment if coverage matters.",
    applies_to=("*",),
    default_severity=Severity.INFO,
    score_category=ScoreCategory.META,
    checklist_ref="—",
)
def gen_limit_reached(ctx: CheckContext) -> CheckOutcome:
    """Hit on every limit event of the artifact."""
    evidence = [
        ev(
            EvidenceForm.METRIC,
            f"limit={e.limit.value} threshold={e.threshold} observed={e.observed}",
        )
        for e in ctx.features.limit_events
    ]
    if ctx.artifact.truncated:
        declared = ctx.artifact.declared_size or ctx.artifact.size
        evidence.append(
            ev(
                EvidenceForm.METRIC,
                f"limit=root_size threshold={ctx.limits.max_root_size} observed={declared}",
            )
        )
    return finish(evidence)
