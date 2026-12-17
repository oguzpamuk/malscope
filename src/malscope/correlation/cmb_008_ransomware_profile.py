"""CMB-008: Ransomware profile (catalog 8.20).

What/why: STR-013 (inhibit recovery: shadow copy deletion ...) AND (PE-039
crypto + file walking + extension list, or STR-020 ransom note) in the same
subtree (CL 11.3 "crypto + file enumeration + shadow copy deletion").

Severity: critical. Chain scope: root only.

FP: very low.
"""

from __future__ import annotations

from malscope.core.check import CheckOutcome, check
from malscope.core.context import CorrelationContext
from malscope.core.enums import CheckScope, ScoreCategory, Severity
from malscope.correlation import _common as kx


@check(
    id="CMB-008",
    slug="CMB.PROFILE.RANSOMWARE",
    title="Ransomware profile",
    description=(
        "Recovery inhibition is combined with an encryption/file-walk profile or a ransom "
        "note. CL 6.9 CP-6, 11.3."
    ),
    recommendation="Treat as ransomware; isolate affected hosts and protect backups.",
    applies_to=("*",),
    root_only=True,
    default_severity=Severity.CRITICAL,
    score_category=ScoreCategory.CAPABILITY,
    rule_ref="11.3/capability/ransomware_logic",
    dedup_key="ransomware",
    attack=("T1486", "T1490"),
    scope=CheckScope.CORRELATION,
    checklist_ref="6.9 CP-6, 11.3",
)
def cmb_ransomware_profile(ctx: CorrelationContext) -> CheckOutcome:
    """STR-013 and (PE-039 or STR-020)."""
    tree = ctx.subtree()
    inhibit = kx.any_of(ctx, ["STR-013"], tree)
    impact = kx.any_of(ctx, ["PE-039", "STR-020"], tree)
    if inhibit and impact:
        return kx.hit(ctx, [inhibit[0], impact[0]])
    return CheckOutcome.passed()
