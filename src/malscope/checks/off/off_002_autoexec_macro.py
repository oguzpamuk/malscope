"""OFF-002: Auto-executing macro trigger (catalog 8.7).

What/why: a ``Sub`` named ``AutoOpen``, ``Document_Open``, ``Workbook_Open``,
``Auto_Close``, ``App_*`` or an ActiveX event (``*_Layout``, ``*_Painted``,
``*_GotFocus``, ``*_Change``, ``*_Click``, ``*_MouseMove``) runs code without
further user interaction (first half of the PRD FR-26 "AutoOpen + Shell").
Evaluated on ``vba_source`` children; the document level passes when VBA
children exist (catalog 8.7 note).

Severity: high.

FP: medium - corporate macros use ``Workbook_Open``.
"""

from __future__ import annotations

from malscope.checks.off import _common as oc
from malscope.checks.off import _patterns as pt
from malscope.checks.scr import _common as cm
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import ScoreCategory, Severity


@check(
    id="OFF-002",
    slug="OFF.VBA.AUTOEXEC",
    title="Auto-executing macro trigger",
    description=(
        "A VBA procedure is named after an automatic trigger (AutoOpen, Document_Open, "
        "Workbook_Open, ActiveX _Layout/_Painted events ...), so it runs without further user "
        "action. CL 4.6 B."
    ),
    recommendation=(
        "Review what the trigger procedure calls; escalate if it reaches Shell/download."
    ),
    applies_to=("office", "vba_source"),
    default_severity=Severity.HIGH,
    score_category=ScoreCategory.CAPABILITY,
    rule_ref="11.3/capability/autoexec_doc",
    dedup_key="autoexec",
    # ANL-30: AutoOpen in a document is not template persistence (T1137.001 = OFF-018).
    attack=("T1204.002", "T1059.005"),
    checklist_ref="4.6 B",
)
def off_autoexec_macro(ctx: CheckContext) -> CheckOutcome:
    """List auto-exec procedure names per module."""
    hits = oc.vba_find(ctx, {"OFF_AUTOEXEC": pt.AUTOEXEC})
    evidence = [oc.vba_evidence(src, m) for src, m in hits]
    return cm.outcome(evidence, default=Severity.HIGH, patterns_evaluated=1)
