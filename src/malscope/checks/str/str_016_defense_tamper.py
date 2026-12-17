"""STR-016: Disabling security products or adding exclusions (catalog 8.2).

What: ``Set-MpPreference ... -Disable(RealtimeMonitoring|BehaviorMonitoring|
IOAVProtection|ScriptScanning) $true``, ``Add-MpPreference ...
-Exclusion(Path|Process|Extension)``, ``DisableAntiSpyware``,
``DisableRealtimeMonitoring``, ``sc stop|config WinDefend``, ``netsh
advfirewall set <profile> state off``, ``MpCmdRun -RemoveDefinitions``.

Why: explicit intent to disable defences; rare in end-user software
(CL 4.5, 6.5 AA-9).

Severity: high. SCR-013 suppresses it for scripts.

FP: low (enterprise security product setup scripts).
"""

from __future__ import annotations

from malscope.checks.gen._base import finish
from malscope.checks.str import _patterns as sp
from malscope.checks.str._common import pattern_evidence
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import ScoreCategory, Severity
from malscope.core.modelkeys import TEXT


@check(
    id="STR-016",
    title="Security product disabling or exclusion command",
    description=(
        "Commands that disable Microsoft Defender features, add exclusions, stop the "
        "Defender service or turn off the firewall show intent to blind defences (CL "
        "4.5, 6.5 AA-9)."
    ),
    recommendation="Verify Defender settings and exclusions on affected hosts.",
    applies_to=("*",),
    default_severity=Severity.HIGH,
    score_category=ScoreCategory.CAPABILITY,
    rule_ref="11.3/capability/anti_analysis",
    dedup_key="defense_tamper",
    attack=("T1562.001",),
    models=(TEXT,),
    checklist_ref="4.5, 6.5 AA-9",
)
def str_defense_tamper(ctx: CheckContext) -> CheckOutcome:
    """Hit on any pattern of the check's list."""
    _, evidence, _ = pattern_evidence(ctx, sp.DEFENDER)
    return finish(evidence, metrics={"patterns_evaluated": len(sp.DEFENDER)})
