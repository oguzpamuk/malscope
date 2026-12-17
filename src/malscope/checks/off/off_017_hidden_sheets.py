"""OFF-017: Hidden or very hidden worksheet / macro sheet (catalog 8.7).

What/why: OOXML ``<sheet state="hidden|veryHidden">`` and BIFF ``BOUNDSHEET``
hsState 1/2 (``OfficeSheet.state``); falls back to ``OoxmlModel.hidden_sheets``
names. ``veryHidden`` cannot be unhidden from the UI and is used to hide
payloads or XLM formulas. Covers normal worksheets too (macro sheets are
also OFF-008 evidence).

Severity: low; medium for ``veryHidden``.

FP: medium - ``hidden`` is common.
"""

from __future__ import annotations

from malscope.checks.off import _common as oc
from malscope.checks.scr import _common as cm
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import ScoreCategory, Severity
from malscope.core.models import Evidence
from malscope.core.parsed import OoxmlModel


@check(
    id="OFF-017",
    slug="OFF.EXCEL.HIDDEN_SHEET",
    title="Hidden or very hidden worksheet",
    description=(
        "The workbook has hidden or veryHidden sheets; veryHidden sheets cannot be shown from "
        "the user interface. CL 4.6 C."
    ),
    recommendation="Inspect hidden sheet contents for formulas or encoded data.",
    applies_to=("office",),
    default_severity=Severity.LOW,
    score_category=ScoreCategory.STRUCTURE,
    attack=("T1564",),
    checklist_ref="4.6 C",
)
def off_hidden_sheets(ctx: CheckContext) -> CheckOutcome:
    """Hidden sheets; veryHidden escalates."""
    model = oc.office_model(ctx)
    evidence: list[Evidence] = []
    very = False
    for s in model.sheets:
        if s.state.lower() in ("hidden", "veryhidden"):
            v = s.state.lower() == "veryhidden"
            very |= v
            evidence.append(
                cm.field_evidence("sheet", f"{s.name} kind={s.kind} state={s.state}", raises=v)
            )
    if not evidence and isinstance(model, OoxmlModel):
        evidence = [cm.field_evidence("sheet", f"{n} state=hidden") for n in model.hidden_sheets]
    return cm.outcome(
        evidence,
        default=Severity.LOW,
        severity=Severity.MEDIUM if very else None,
        reason="veryHidden sheet" if very else None,
    )
