"""OFF-020: Document metadata and lure indicators (catalog 8.7).

What/why: ``docProps/core.xml``/``app.xml`` or OLE ``SummaryInformation``
fields (creator, lastModifiedBy, Company, Template, Application) as clustering
pivots - user names are masked (``<user:hash8>``); and lure text in the
document (``enable editing/content/macros``, Turkish equivalents, "this
document was created/protected", "protected by DocuSign/Microsoft Office 365/
Norton"). Lure evidence carries ``OFF_LURE_*`` pattern ids (used by CMB-002).

Severity: info (metadata only); low when a lure phrase is present.

FP: low (lure phrases).
"""

from __future__ import annotations

from malscope.checks.gen._text import text_index
from malscope.checks.off import _common as oc
from malscope.checks.off import _patterns as pt
from malscope.checks.scr import _common as cm
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import EvidenceForm, EvidenceKind, ScoreCategory, Severity
from malscope.core.modelkeys import TEXT
from malscope.core.models import Evidence, Location


@check(
    id="OFF-020",
    slug="OFF.META.LURE",
    title="Document metadata and lure text",
    description=(
        "Reports document metadata (author/company/template/application; user names masked) "
        "and 'enable content/macros' style lure text. Lure text raises it to low. CL 4.6 D."
    ),
    recommendation=(
        "Use metadata as clustering pivot; lure text plus macros is a strong combination."
    ),
    applies_to=("office",),
    default_severity=Severity.INFO,
    score_category=ScoreCategory.DELIVERY,
    attack=("T1566.001",),
    checklist_ref="4.6 D",
)
def off_metadata_lure(ctx: CheckContext) -> CheckOutcome:
    """Metadata fields + lure phrases from the text view."""
    model = oc.office_model(ctx)
    evidence: list[Evidence] = []
    for key, value in sorted(model.metadata.items()):
        if not value.strip():
            continue
        shown = oc.mask_user(value) if key.lower().replace(" ", "_") in pt.USER_FIELDS else value
        evidence.append(cm.field_evidence(f"meta.{key}", shown))
    text_view = ctx.try_model(TEXT)
    lure: list[cm.Match] = []
    if text_view is not None:
        lure = cm.dedupe(cm.find_all(ctx, pt.LURE, text_view.text, max_hits=3))
    idx = text_index(text_view) if text_view is not None else None
    for m in lure:
        location = None
        if idx is not None and m.offset is not None:
            # ANL-23: say what the offset refers to (string origin / text line).
            offset, kind, line, origin = idx.locate(m.offset)
            location = Location(kind=kind, offset=offset, line=line, path=origin or "text view")
        evidence.append(
            Evidence(
                form=EvidenceForm.PATTERN,
                value=m.value,
                kind=EvidenceKind.STATIC_STRING,
                location=location,
                pattern_id=m.pattern_id,
                offsets=(m.offset,) if m.offset is not None else (),
                raises_severity=True,
            )
        )
    return cm.outcome(
        evidence,
        default=Severity.INFO,
        severity=Severity.LOW if lure else None,
        reason="document text contains an 'enable content/macros' lure" if lure else None,
        patterns_evaluated=len(pt.LURE),
    )
