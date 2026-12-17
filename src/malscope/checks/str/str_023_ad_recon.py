"""STR-023: Domain / AD discovery commands (catalog 8.2).

What: ``nltest /domain_trusts|/dclist``, ``net group "domain admins"``,
``net user /domain``, ``dsquery``, ``AdFind``, ``Get-ADComputer``,
``SharpHound``, ``Invoke-BloodHound``, ``setspn -q|-T``.

Why: post-initial-access discovery; frequent in loaders and hands-on-keyboard
scripts (CL 6.9 CP-5).

Severity: medium.

FP: medium (administration scripts).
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
    id="STR-023",
    title="Domain / Active Directory reconnaissance command",
    description=(
        "Domain trust, domain admin, SPN and BloodHound-style enumeration commands are "
        "typical post-compromise discovery steps (CL 6.9 CP-5)."
    ),
    recommendation="Check for lateral-movement preparation; review AD audit logs.",
    applies_to=("*",),
    default_severity=Severity.MEDIUM,
    score_category=ScoreCategory.CAPABILITY,
    attack=("T1087.002", "T1482", "T1069.002"),
    models=(TEXT,),
    checklist_ref="6.9 CP-5",
)
def str_ad_recon(ctx: CheckContext) -> CheckOutcome:
    """Hit on any pattern of the check's list."""
    _, evidence, _ = pattern_evidence(ctx, sp.AD_RECON)
    return finish(evidence, metrics={"patterns_evaluated": len(sp.AD_RECON)})
