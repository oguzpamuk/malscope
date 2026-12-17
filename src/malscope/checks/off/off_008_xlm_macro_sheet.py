"""OFF-008: Excel 4.0 (XLM) macro sheet (catalog 8.7).

What/why: BIFF8 ``BOUNDSHEET`` of type macro sheet (reported as
``kind=macrosheet`` with visibility), OOXML ``xl/macrosheets/`` parts, or XLM
formulas. ``Auto_Open``/``Auto_Close`` defined names and ``EXEC``/``CALL``/
``REGISTER`` formulas make it run automatically / reach the OS. XLM macros were
long used to evade detection.

Severity: medium; high with an Auto_Open/Auto_Close name or an EXEC/CALL/
REGISTER formula; critical when all three meet: an Auto_Open/Auto_Close name,
a ``veryHidden`` macro sheet and an EXEC/CALL/REGISTER formula (the full
hidden auto-run XLM dropper, ANL-25/S7).

FP: low-medium - old financial templates.
"""

from __future__ import annotations

from malscope.checks.off import _common as oc
from malscope.checks.off import _patterns as pt
from malscope.checks.scr import _common as cm
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import LocationKind, ScoreCategory, Severity
from malscope.core.models import Evidence, Location
from malscope.core.parsed import OoxmlModel


@check(
    id="OFF-008",
    slug="OFF.XLM.MACRO_SHEET",
    title="Excel 4.0 (XLM) macro sheet",
    description=(
        "The workbook contains an Excel 4.0 macro sheet. Escalated when an Auto_Open/"
        "Auto_Close name or EXEC/CALL/REGISTER formulas are present. CL 4.6 C."
    ),
    recommendation="Dump the macro-sheet formulas and follow EXEC/CALL/REGISTER targets.",
    applies_to=("office",),
    default_severity=Severity.MEDIUM,
    score_category=ScoreCategory.CAPABILITY,
    rule_ref="11.3/capability/autoexec_doc",
    dedup_key="autoexec",
    attack=("T1059", "T1564"),
    checklist_ref="4.6 C",
    version="1.1.0",
)
def off_xlm_macro_sheet(ctx: CheckContext) -> CheckOutcome:
    """Macro sheets, auto names and dangerous XLM formulas."""
    model = oc.office_model(ctx)
    evidence: list[Evidence] = []
    for sheet in model.sheets:
        if sheet.kind == "macrosheet":
            evidence.append(
                cm.field_evidence(
                    "sheet",
                    f"{sheet.name} kind=macrosheet state={sheet.state}",
                    location=(
                        Location(kind=LocationKind.OOXML_PART, path=sheet.part)
                        if sheet.part
                        else None
                    ),
                )
            )
    if isinstance(model, OoxmlModel) and not evidence:
        for part in model.parts:
            if part.lower().startswith("xl/macrosheets/") and part.lower().endswith(".xml"):
                evidence.append(
                    cm.field_evidence(
                        "part", part, location=Location(kind=LocationKind.OOXML_PART, path=part)
                    )
                )
    formulas = [f for f in model.macro_formulas if pt.XLM_FORMULA.search(f[:4096])]
    if not evidence and not formulas:
        return CheckOutcome.passed(patterns_evaluated=2)
    auto = [n for n in model.defined_names if n.lower() in pt.XLM_AUTONAMES]
    danger = [f for f in formulas if pt.XLM_DANGEROUS.search(f[:4096])]
    evidence += [cm.field_evidence("definedName", n, raises=True) for n in auto]
    evidence += [cm.field_evidence("formula", f, raises=f in danger) for f in formulas[:10]]
    very_hidden = any(
        s.kind == "macrosheet" and (s.state or "").lower() == "veryhidden" for s in model.sheets
    )
    reason = None
    severity = Severity.HIGH
    if auto and danger and very_hidden:
        severity = Severity.CRITICAL
        reason = "Auto_Open name + veryHidden macro sheet + EXEC/CALL/REGISTER formula"
    elif auto:
        reason = "Auto_Open/Auto_Close defined name"
    elif danger:
        reason = "EXEC/CALL/REGISTER formula"
    return cm.outcome(
        evidence,
        default=Severity.MEDIUM,
        severity=severity if reason else None,
        reason=reason,
        patterns_evaluated=2,
    )
