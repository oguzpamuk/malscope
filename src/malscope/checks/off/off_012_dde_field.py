r"""OFF-012: DDE / DDEAUTO field (catalog 8.7).

What/why: Word field instructions (``w:instrText`` runs joined, ``w:fldSimple``)
starting with ``DDE``/``DDEAUTO``; Excel DDE formulas ``=app|'args'!cell`` and
``ddeService`` external links; RTF ``\\fldinst`` with ``DDEAUTO``. Command
execution without macros.

Severity: high.

FP: low - legacy DDE integrations.
"""

from __future__ import annotations

from malscope.checks.off import _common as oc
from malscope.checks.off import _patterns as pt
from malscope.checks.scr import _common as cm
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import ScoreCategory, Severity
from malscope.core.filetypes import FileType
from malscope.core.models import Evidence


@check(
    id="OFF-012",
    slug="OFF.DDE.FIELD",
    title="DDE/DDEAUTO field",
    description=(
        "The document contains a DDE/DDEAUTO field, a DDE cell formula or a DDE external "
        "link, executing commands without macros. CL 4.6 D."
    ),
    recommendation="Read the DDE command; treat as code execution attempt.",
    applies_to=("office", "rtf"),
    default_severity=Severity.HIGH,
    score_category=ScoreCategory.CAPABILITY,
    rule_ref="11.3/capability/autoexec_doc",
    dedup_key="autoexec",
    attack=("T1559.002",),
    checklist_ref="4.6 D",
)
def off_dde_field(ctx: CheckContext) -> CheckOutcome:
    """DDE in field codes, links, formulas or RTF fldinst."""
    evidence: list[Evidence] = []
    if ctx.real_type is FileType.RTF:
        fields: tuple[str, ...] = oc.rtf_model(ctx).field_instructions
        links: tuple[str, ...] = ()
        formulas: tuple[str, ...] = ()
    else:
        model = oc.office_model(ctx)
        fields, links, formulas = model.field_codes, model.dde_links, model.macro_formulas
    evidence += [cm.field_evidence("field", f) for f in fields if pt.DDE_FIELD.match(f[:4096])]
    evidence += [cm.field_evidence("dde_link", link) for link in links]
    evidence += [
        cm.field_evidence("formula", f) for f in formulas if pt.DDE_FORMULA.search(f[:4096])
    ]
    return cm.outcome(evidence, default=Severity.HIGH, patterns_evaluated=2)
