"""CMB-007: Stealer profile (catalog 8.20).

What/why: credential targeting (STR-019 at high, PE-013, SCR-015, NET-005)
AND an exfiltration channel (STR-005, NET-006, HTM-004) in the same subtree
(root chain scope, i.e. anywhere in the analysed tree). Collection plus an
outbound channel defines a stealer.

Severity: critical.

FP: low.
"""

from __future__ import annotations

from malscope.core.check import CheckOutcome, check
from malscope.core.context import CorrelationContext
from malscope.core.enums import CheckScope, ScoreCategory, Severity
from malscope.correlation import _common as kx


@check(
    id="CMB-007",
    slug="CMB.PROFILE.STEALER",
    title="Stealer profile: credential targeting + exfiltration channel",
    description=(
        "Credential/browser/wallet targeting is combined with an exfiltration channel "
        "(Telegram/Discord/Slack, SMTP/FTP config, phishing form post). CL 6.9 CP-5."
    ),
    recommendation="Assume credential theft; rotate credentials of affected users.",
    applies_to=("*",),
    root_only=True,
    default_severity=Severity.CRITICAL,
    score_category=ScoreCategory.CAPABILITY,
    rule_ref="11.3/capability/credential_theft",
    dedup_key="credential_theft",
    attack=("T1555", "T1567"),
    scope=CheckScope.CORRELATION,
    checklist_ref="6.9 CP-5",
)
def cmb_stealer_profile(ctx: CorrelationContext) -> CheckOutcome:
    """Credential targeting + exfil channel in the tree."""
    tree = ctx.subtree()
    cred = kx.any_of(ctx, ["STR-019"], tree, Severity.HIGH) + kx.any_of(
        ctx, ["PE-013", "SCR-015", "NET-005"], tree
    )
    exfil = kx.any_of(ctx, ["STR-005", "NET-006", "HTM-004"], tree)
    if cred and exfil:
        return kx.hit(ctx, [cred[0], exfil[0]])
    return CheckOutcome.passed()
