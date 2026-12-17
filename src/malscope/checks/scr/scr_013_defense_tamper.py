"""SCR-013: Security product tampering from script (catalog 8.12).

What/why: The script disables or excludes security products (Set-MpPreference -Disable*,
Add-MpPreference -Exclusion*, WinDefend service, firewall off, MpCmdRun -RemoveDefinitions).
CL 4.5.

Severity: high - a command written to be executed that weakens protection signals intent
more strongly than the same string in a binary (STR-016).

FP: low - security product setup scripts.
"""

from __future__ import annotations

from malscope.checks.scr import _common as cm
from malscope.checks.scr import _patterns as pt
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import ScoreCategory, Severity
from malscope.core.modelkeys import SCRIPT


@check(
    id="SCR-013",
    slug="SCR.EVASION.SECURITY_PRODUCT",
    title="Security product tampering from script",
    description=(
        "The script disables or excludes security products (Set-MpPreference -Disable*, "
        "Add-MpPreference -Exclusion*, WinDefend service, firewall off, MpCmdRun "
        "-RemoveDefinitions). CL 4.5."
    ),
    recommendation="Treat as defense evasion; check endpoint protection state on affected hosts.",
    applies_to=("script_real", "cmdline"),
    default_severity=Severity.HIGH,
    score_category=ScoreCategory.CAPABILITY,
    rule_ref="11.3/capability/anti_analysis",
    dedup_key="defense_tamper",
    suppresses=("STR-016",),
    attack=("T1562.001",),
    models=(SCRIPT,),
    checklist_ref="4.5",
)
def scr_defense_tamper(ctx: CheckContext) -> CheckOutcome:
    """Collect every matching pattern as evidence."""
    matches, raw = cm.scan_script(ctx, pt.DEFENSE_TAMPER)
    evidence = [cm.match_evidence(ctx, m, raw) for m in cm.dedupe(matches)]
    return cm.outcome(evidence, default=Severity.HIGH, patterns_evaluated=len(pt.DEFENSE_TAMPER))
