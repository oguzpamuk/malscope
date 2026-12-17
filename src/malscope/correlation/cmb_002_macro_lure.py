"""CMB-002: Macro + "enable content" lure (catalog 8.20).

What/why: OFF-001 (or OFF-008) AND OFF-020 with lure evidence (``OFF_LURE_*``
pattern id, i.e. OFF-020 at low or above) on the same document. Social
engineering that tells the user to enable the macro that is present.

Severity: high.

FP: low.
"""

from __future__ import annotations

from malscope.core.check import CheckOutcome, check
from malscope.core.context import CorrelationContext
from malscope.core.enums import CheckScope, ScoreCategory, Severity
from malscope.correlation import _common as kx


@check(
    id="CMB-002",
    slug="CMB.OFFICE.MACRO_LURE",
    title="Macro document with 'enable content' lure",
    description=(
        "The document contains macros (VBA or XLM) and instructs the user to enable them. CL 4.6."
    ),
    recommendation="Treat as phishing document; review the macros.",
    applies_to=("office",),
    default_severity=Severity.HIGH,
    score_category=ScoreCategory.DELIVERY,
    attack=("T1204.002", "T1566.001"),
    scope=CheckScope.CORRELATION,
    checklist_ref="4.6",
)
def cmb_macro_lure(ctx: CorrelationContext) -> CheckOutcome:
    """Macro finding (document or its extracted VBA project) + lure on the document.

    The macro side looks at the whole subtree because an OOXML document reports
    ``OFF-001`` on its extracted ``vbaProject.bin`` child; nested office
    artifacts pass so the chain is reported once, on the outermost document.
    """
    if kx.has_ancestor_of_group(ctx, "office"):
        return CheckOutcome.passed()
    here = frozenset({ctx.artifact.id})
    macro = kx.any_of(ctx, ["OFF-001", "OFF-008"], ctx.subtree())
    lure = [
        f
        for f in kx.any_of(ctx, ["OFF-020"], here)
        if any((e.pattern_id or "").startswith("OFF_LURE") for e in f.evidence)
        or f.severity.rank >= Severity.LOW.rank
    ]
    if macro and lure:
        return kx.hit(ctx, [macro[0], lure[0]])
    return CheckOutcome.passed()
