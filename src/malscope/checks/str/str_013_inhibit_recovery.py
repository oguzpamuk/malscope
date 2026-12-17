"""STR-013: Shadow copy deletion / recovery inhibition (catalog 8.2).

What: ``vssadmin delete shadows`` / ``resize shadowstorage``, ``wmic shadowcopy
delete``, ``Win32_ShadowCopy ... Delete``, ``bcdedit /set {default}
recoveryenabled no`` / ``bootstatuspolicy ignoreallfailures``, ``wbadmin delete
catalog|systemstatebackup``, ``Get-WmiObject Win32_Shadowcopy | ... Delete``.

Why: standard pre-encryption step of ransomware; rare in legitimate software
(CL 3.5, 6.9 CP-6).

Severity: high.

FP: low (backup management tools).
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
    id="STR-013",
    title="Shadow copy deletion or recovery inhibition command",
    description=(
        "Commands that delete shadow copies, backups or disable recovery are a standard "
        "ransomware preparation step (CL 3.5, 6.9 CP-6)."
    ),
    recommendation=(
        "Treat as ransomware precursor; check for encryption and ransom-note " "indicators."
    ),
    applies_to=("*",),
    default_severity=Severity.HIGH,
    score_category=ScoreCategory.CAPABILITY,
    rule_ref="11.3/capability/ransomware_logic",
    dedup_key="inhibit_recovery",
    attack=("T1490",),
    models=(TEXT,),
    checklist_ref="3.5, 6.9 CP-6",
)
def str_inhibit_recovery(ctx: CheckContext) -> CheckOutcome:
    """Hit on any pattern of the check's list."""
    _, evidence, _ = pattern_evidence(ctx, sp.SHADOW)
    return finish(evidence, metrics={"patterns_evaluated": len(sp.SHADOW)})
