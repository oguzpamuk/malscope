"""PDF-005: External actions - /URI, /SubmitForm, /GoToR, /GoToE, /ImportData (catalog 8.9).

What/why: action counts and URIs (IOC context). Most phishing PDFs only hold
links; a single link annotation covering >= 50 % of the page (``/Rect`` vs
``/MediaBox``) is a lure pattern, as is ``/SubmitForm`` to an external URL.

Severity: info; medium for the full-page link or external SubmitForm.

FP: high (info), medium (medium).
"""

from __future__ import annotations

from malscope.checks.pdf import _common as fc
from malscope.checks.pdf import _patterns as pt
from malscope.checks.scr import _common as cm
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import ScoreCategory, Severity
from malscope.core.modelkeys import PDF
from malscope.core.models import Evidence
from malscope.core.parsed import PdfModel


def _area(m: object) -> float:
    x1, y1, x2, y2 = (float(v) for v in m.groups())  # type: ignore[attr-defined]
    return abs(x2 - x1) * abs(y2 - y1)


def _page_area(pdf: PdfModel) -> float:
    for obj in pdf.objects:
        if m := pt.MEDIABOX.search(obj.dictionary_text[:65536]):
            try:
                return _area(m)
            except ValueError:
                continue
    return 0.0


@check(
    id="PDF-005",
    slug="PDF.ACTION.EXTERNAL",
    title="External actions (URI/SubmitForm/GoToR/GoToE/ImportData)",
    description=(
        "Lists external actions and URIs. Escalated when one link annotation covers at least "
        "half of the page or a form submits to an external URL. CL 4.8."
    ),
    recommendation="Collect URIs as IOC; full-page links are typical phishing lures.",
    applies_to=("pdf",),
    default_severity=Severity.INFO,
    score_category=ScoreCategory.DELIVERY,
    attack=("T1566.002",),
    models=(PDF,),
    checklist_ref="4.8",
)
def pdf_external_actions(ctx: CheckContext) -> CheckOutcome:
    """Count external actions; full-page link / external submit escalate."""
    pdf = ctx.model(PDF)
    counts = {a: fc.kc(pdf, a) for a in pt.EXTERNAL_ACTIONS}
    if not any(counts.values()) and not pdf.uris:
        return CheckOutcome.passed()
    evidence: list[Evidence] = (
        [cm.metric_evidence(" ".join(f"{k}={v}" for k, v in counts.items() if v))]
        if any(counts.values())
        else []
    )
    evidence += [cm.field_evidence("URI", u) for u in pdf.uris[:15]]
    reasons: list[str] = []
    page = _page_area(pdf)
    for obj in pdf.objects:
        d = obj.dictionary_text[:65536]
        if page > 0 and "/Link" in obj.names and (m := pt.RECT.search(d)):
            try:
                ratio = _area(m) / page
            except ValueError:
                continue
            if ratio >= 0.5:
                reasons.append("full-page link annotation")
                evidence.append(
                    cm.field_evidence(
                        "Link.Rect",
                        f"covers {ratio:.0%} of page",
                        location=fc.obj_loc(obj),
                        raises=True,
                    )
                )
        if sm := pt.SUBMIT_URL.search(d):
            reasons.append("SubmitForm to external URL")
            evidence.append(
                cm.field_evidence(
                    "SubmitForm", sm.group("u"), location=fc.obj_loc(obj), raises=True
                )
            )
    return cm.outcome(
        evidence,
        default=Severity.INFO,
        severity=Severity.MEDIUM if reasons else None,
        reason="; ".join(sorted(set(reasons))) if reasons else None,
    )
