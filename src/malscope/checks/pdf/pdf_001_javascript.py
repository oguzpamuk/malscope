"""PDF-001: PDF contains JavaScript (catalog 8.9).

What/why: normalised ``/JS`` or ``/JavaScript`` names >= 1; the JS text is
extracted as a ``pdf_js`` child (SCR checks apply to it). Most legitimate PDFs
have no JavaScript; interactive forms are the exception.

Severity: medium; high when the JS calls ``eval``/``unescape``/
``String.fromCharCode`` >= 3 times or holds a single string >= 10 KB.

FP: medium - interactive forms.
"""

from __future__ import annotations

from malscope.checks.pdf import _common as fc
from malscope.checks.pdf import _patterns as pt
from malscope.checks.scr import _common as cm
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import LocationKind, ScoreCategory, Severity
from malscope.core.modelkeys import PDF
from malscope.core.models import Location


@check(
    id="PDF-001",
    slug="PDF.ACTIVE.JAVASCRIPT",
    title="PDF contains JavaScript",
    description=(
        "The PDF contains /JS or /JavaScript entries. Escalated when the script uses eval/"
        "unescape/fromCharCode repeatedly or embeds a >= 10 KB string. CL 4.8."
    ),
    recommendation="Review the extracted pdf_js child and the SCR/PDF-010 results on it.",
    applies_to=("pdf",),
    default_severity=Severity.MEDIUM,
    score_category=ScoreCategory.CAPABILITY,
    dedup_key="pdf_active",
    attack=("T1059.007",),
    models=(PDF,),
    checklist_ref="4.8",
)
def pdf_javascript(ctx: CheckContext) -> CheckOutcome:
    """JS names present; suspicious JS content escalates."""
    pdf = ctx.model(PDF)
    n = fc.kc(pdf, "/JS") + fc.kc(pdf, "/JavaScript")
    if n < 1 and not pdf.javascript_sources:
        return CheckOutcome.passed()
    evidence = [
        cm.metric_evidence(f"/JS={fc.kc(pdf, '/JS')} /JavaScript={fc.kc(pdf, '/JavaScript')}")
    ]
    suspicious = 0
    longest = 0
    for obj_id, js in pdf.javascript_sources[:50]:
        text = cm.bounded(js)
        hits = len(pt.JS_SUSPICIOUS.findall(text))
        suspicious += hits
        m = pt.JS_LONG_STRING.search(text)
        longest = max(longest, len(m.group(0)) if m else 0)
        evidence.append(
            cm.field_evidence(
                "js", text[:200], location=Location(kind=LocationKind.PDF_OBJECT, object_id=obj_id)
            )
        )
    esc = suspicious >= 3 or longest >= 10240
    if esc:
        evidence.append(
            cm.metric_evidence(
                f"eval/unescape/fromCharCode={suspicious} longest_string={longest}", raises=True
            )
        )
    return cm.outcome(
        evidence,
        default=Severity.MEDIUM,
        severity=Severity.HIGH if esc else None,
        reason="JavaScript uses decode/eval primitives or a >= 10 KB string" if esc else None,
    )
