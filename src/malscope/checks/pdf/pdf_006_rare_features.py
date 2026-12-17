"""PDF-006: Dangerous or rare features (XFA / RichMedia / JBIG2 / Flash) (catalog 8.9).

What/why: normalised name counts of ``/XFA``, ``/RichMedia``,
``/JBIG2Decode``, ``/Flash``, ``/3D``, ``/Sound``, ``/Movie`` - historical
exploit surfaces (JBIG2 in targeted attacks).

Severity: low; medium when ``/RichMedia`` or ``/JBIG2Decode`` appears together
with ``/JS``.

FP: medium - XFA forms and scanned JBIG2 documents are common.
"""

from __future__ import annotations

from malscope.checks.pdf import _common as fc
from malscope.checks.pdf import _patterns as pt
from malscope.checks.scr import _common as cm
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import ScoreCategory, Severity
from malscope.core.modelkeys import PDF


@check(
    id="PDF-006",
    slug="PDF.FEATURE.RARE",
    title="Rare or dangerous PDF features (XFA/RichMedia/JBIG2/Flash)",
    description=(
        "The PDF uses historically exploited features (XFA, RichMedia, JBIG2, Flash, 3D, "
        "Sound, Movie). Escalated for RichMedia/JBIG2 combined with JavaScript. CL 4.8."
    ),
    recommendation="Review the feature objects; check for JavaScript driving them.",
    applies_to=("pdf",),
    default_severity=Severity.LOW,
    score_category=ScoreCategory.CAPABILITY,
    dedup_key="pdf_active",
    attack=("T1203",),
    models=(PDF,),
    checklist_ref="4.8",
)
def pdf_rare_features(ctx: CheckContext) -> CheckOutcome:
    """Feature counts; RichMedia/JBIG2 + JS escalates."""
    pdf = ctx.model(PDF)
    found = {f: fc.kc(pdf, f) for f in pt.RARE_FEATURES if fc.kc(pdf, f)}
    if not found:
        return CheckOutcome.passed()
    js = fc.kc(pdf, "/JS") + fc.kc(pdf, "/JavaScript") > 0
    esc = js and bool({"/RichMedia", "/JBIG2Decode"} & set(found))
    evidence = [
        cm.metric_evidence(f"{k}={v}", raises=esc and k in ("/RichMedia", "/JBIG2Decode"))
        for k, v in found.items()
    ]
    return cm.outcome(
        evidence,
        default=Severity.LOW,
        severity=Severity.MEDIUM if esc else None,
        reason="RichMedia/JBIG2 combined with JavaScript" if esc else None,
    )
