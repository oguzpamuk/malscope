"""SCR-012: Persistence setup in script (catalog 8.12).

What/why: The script installs persistence (Run keys, scheduled tasks, services, WMI
subscriptions, Startup folder, cron, systemd, shell rc files). CL 4.5.

Severity: medium - Persistence capability.

FP: medium - installer and deployment scripts.
"""

from __future__ import annotations

from malscope.checks.scr import _common as cm
from malscope.checks.scr import _patterns as pt
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import ScoreCategory, Severity
from malscope.core.modelkeys import SCRIPT


@check(
    id="SCR-012",
    slug="SCR.PERSISTENCE.SETUP",
    title="Persistence setup in script",
    description=(
        "The script installs persistence (Run keys, scheduled tasks, services, WMI subscriptions, "
        "Startup folder, cron, systemd, shell rc files). CL 4.5."
    ),
    recommendation=(
        "Identify the persisted program and remove the persistence entry during response."
    ),
    applies_to=("script_real", "cmdline"),
    default_severity=Severity.MEDIUM,
    score_category=ScoreCategory.CAPABILITY,
    rule_ref="11.3/capability/persistence",
    dedup_key="persistence",
    suppresses=("STR-015",),
    attack=("T1547.001", "T1053.005", "T1546.003"),
    models=(SCRIPT,),
    checklist_ref="4.5",
)
def scr_persistence(ctx: CheckContext) -> CheckOutcome:
    """Collect every matching pattern as evidence."""
    matches, raw = cm.scan_script(ctx, pt.PERSISTENCE)
    evidence = [cm.match_evidence(ctx, m, raw) for m in cm.dedupe(matches)]
    return cm.outcome(evidence, default=Severity.MEDIUM, patterns_evaluated=len(pt.PERSISTENCE))
