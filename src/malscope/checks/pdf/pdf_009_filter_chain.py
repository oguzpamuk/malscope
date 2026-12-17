"""PDF-009: Multi-layer filter chain / object-stream hiding (catalog 8.9).

What/why: streams whose ``/Filter`` array holds >= 3 filters, or active
content (``/JS``, ``/OpenAction``) that appears only inside ``/ObjStm`` object
streams. Unnecessary layers make analysis tools struggle.

Severity: low; medium when a >= 3-filter stream holds JavaScript.

FP: medium.
"""

from __future__ import annotations

from malscope.checks.pdf import _common as fc
from malscope.checks.scr import _common as cm
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import ScoreCategory, Severity
from malscope.core.modelkeys import PDF
from malscope.core.models import Evidence

_ACTIVE = ("/JS", "/JavaScript", "/OpenAction")


@check(
    id="PDF-009",
    slug="PDF.OBFUSCATION.FILTER_CHAIN",
    title="Multi-layer filter chain / object stream hiding",
    description=(
        "Streams use three or more stacked filters, or active content only appears inside "
        "object streams. Escalated when a deeply filtered stream holds JavaScript. CL 4.8."
    ),
    recommendation="Decode the stream layers and review the hidden objects.",
    applies_to=("pdf",),
    default_severity=Severity.LOW,
    score_category=ScoreCategory.CAPABILITY,
    dedup_key="obfuscation",
    attack=("T1027",),
    models=(PDF,),
    checklist_ref="4.8",
    params={"min_filters": 3},
)
def pdf_filter_chain(ctx: CheckContext) -> CheckOutcome:
    """Deep filter chains and ObjStm-only active content."""
    pdf = ctx.model(PDF)
    js_ids = {oid for oid, _ in pdf.javascript_sources}
    evidence: list[Evidence] = []
    js_deep = False
    for obj in pdf.objects:
        if len(obj.filters) >= ctx.param("min_filters", 3):
            j = obj.obj_id in js_ids or any(n in obj.names for n in ("/JS", "/JavaScript"))
            js_deep |= j
            evidence.append(
                cm.field_evidence(
                    "filters", " ".join(obj.filters), location=fc.obj_loc(obj), raises=j
                )
            )
    active = [o for o in pdf.objects if any(n in o.names for n in _ACTIVE)]
    if active and all(o.in_object_stream for o in active):
        evidence.append(
            cm.field_evidence(
                "active_content", "only inside /ObjStm", location=fc.obj_loc(active[0])
            )
        )
    return cm.outcome(
        evidence,
        default=Severity.LOW,
        severity=Severity.MEDIUM if js_deep else None,
        reason="a stream with >= 3 filters contains JavaScript" if js_deep else None,
    )
