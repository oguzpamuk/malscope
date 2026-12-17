"""PDF-002: Automatic action on open (catalog 8.9).

What/why: an ``/OpenAction`` or ``/AA`` dictionary triggers an action without
user interaction. A plain ``/GoTo`` opening view is normal.

Severity: low; high when the target action type is JavaScript, Launch, URI,
SubmitForm, GoToR or GoToE.

FP: low (escalated), high (low: ``/GoTo`` is normal).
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
    id="PDF-002",
    slug="PDF.ACTIVE.OPEN_ACTION",
    title="Automatic action on document open",
    description=(
        "The PDF defines /OpenAction or /AA. Escalated when the action is JavaScript, Launch, "
        "URI, SubmitForm, GoToR or GoToE. CL 4.8."
    ),
    recommendation="Inspect the triggered action object.",
    applies_to=("pdf",),
    default_severity=Severity.LOW,
    score_category=ScoreCategory.CAPABILITY,
    rule_ref="11.3/capability/autoexec_doc",
    dedup_key="pdf_active",
    attack=("T1204.002",),
    models=(PDF,),
    checklist_ref="4.8",
)
def pdf_open_action(ctx: CheckContext) -> CheckOutcome:
    """OpenAction/AA presence and action types."""
    pdf = ctx.model(PDF)
    oa, aa = fc.kc(pdf, "/OpenAction"), fc.kc(pdf, "/AA")
    if not (oa or aa or pdf.open_action_types):
        return CheckOutcome.passed()
    types = [t.lstrip("/") for t in pdf.open_action_types]
    active = sorted({t for t in types if t.lower() in pt.ACTIVE_OPEN_TYPES})
    evidence = [cm.metric_evidence(f"/OpenAction={oa} /AA={aa}")]
    evidence += [cm.field_evidence("action_type", t, raises=t in active) for t in types]
    return cm.outcome(
        evidence,
        default=Severity.LOW,
        severity=Severity.HIGH if active else None,
        reason="automatic action type " + ",".join(active) if active else None,
    )
