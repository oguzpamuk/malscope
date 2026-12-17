"""OFF-018: Persistence / system modification from a macro (catalog 8.7).

What/why: ``RegWrite``, Startup folder via ``Environ("APPDATA")``,
``Schedule.Service``, ``schtasks``, writing ``Normal.dotm`` or ``XLSTART``
(Office persistence), ``AccessVBOM`` registry key (trusting VBA project access).

Severity: medium.

FP: low-medium.
"""

from __future__ import annotations

from malscope.checks.off import _common as oc
from malscope.checks.off import _patterns as pt
from malscope.checks.scr import _common as cm
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import ScoreCategory, Severity


@check(
    id="OFF-018",
    slug="OFF.VBA.PERSISTENCE",
    title="Macro installs persistence or modifies the system",
    description=(
        "The VBA code writes registry values, uses the Startup folder or Task Scheduler, "
        "modifies Normal.dotm/XLSTART or enables AccessVBOM. CL 4.6 B."
    ),
    recommendation="Check the referenced registry keys, tasks and Office startup locations.",
    applies_to=("office", "vba_source"),
    default_severity=Severity.MEDIUM,
    score_category=ScoreCategory.CAPABILITY,
    rule_ref="11.3/capability/persistence",
    dedup_key="persistence",
    suppresses=("STR-015",),
    attack=("T1547.001", "T1053.005", "T1137"),
    checklist_ref="4.6 B",
)
def off_macro_persistence(ctx: CheckContext) -> CheckOutcome:
    """Collect persistence tokens."""
    evidence = [oc.vba_evidence(s, m) for s, m in oc.vba_find(ctx, pt.PERSISTENCE)]
    return cm.outcome(evidence, default=Severity.MEDIUM, patterns_evaluated=len(pt.PERSISTENCE))
