"""GEN-023: Organisation targeting keyword (catalog 8.1).

What: the configured ``targeting.keywords`` (organisation name, internal
domains, product names; ``ScanSettings.targeting_keywords``) are searched
case-insensitively in the text view. The keyword itself never appears in the
evidence: it is masked as ``<org-keyword:N>`` (N = 1-based index in the
configured list).

Why: suggests a targeted sample and affects external-sharing decisions
(CL OP-2, PRD NFR-04). No score contribution; highlighted in the report.

Severity: info.

FP: not applicable.
"""

from __future__ import annotations

from malscope.checks.gen._base import ev, finish
from malscope.checks.gen._text import text_index
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import EvidenceForm, ScoreCategory, Severity
from malscope.core.modelkeys import TEXT


@check(
    id="GEN-023",
    title="Organisation targeting keyword present",
    description=(
        "A configured organisation keyword occurs in the artifact, which suggests a "
        "targeted sample (CL 1.3)."
    ),
    recommendation="Do not share the sample externally without approval; inform the owner.",
    applies_to=("*",),
    default_severity=Severity.INFO,
    score_category=ScoreCategory.META,
    models=(TEXT,),
    checklist_ref="1.3",
)
def gen_targeting_keyword(ctx: CheckContext) -> CheckOutcome:
    """Hit once per matching keyword (masked)."""
    keywords = [k for k in ctx.settings.targeting_keywords if k.strip()]
    if not keywords:
        return CheckOutcome.passed()
    idx = text_index(ctx.model(TEXT))
    folded = idx.text.casefold()
    evidence = []
    for i, kw in enumerate(keywords, 1):
        ctx.budget.check()
        pos = folded.find(kw.casefold())
        if pos < 0:
            continue
        offset, loc, line, origin = idx.locate(pos)
        evidence.append(
            ev(
                EvidenceForm.STRING,
                f"<org-keyword:{i}>",
                offset=offset,
                loc=loc,
                line=line,
                path=origin,
            )
        )
    return finish(evidence)
