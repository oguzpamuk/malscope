"""CMB-005: Encoded payload decoded into an executable with strong findings (catalog 8.20).

What/why: a GEN-017, SCR-010 or HTM-002 finding raised to high or above
(decoded result is executable) AND a high/critical finding inside the subtree
of a decoded child of that artifact (e.g. PE-010, SCR-005). An obfuscated
layer hiding an executable that is itself strongly suspicious proves a
deliberate multi-layer delivery.

Severity: critical. Chain scope: root only.

FP: low.
"""

from __future__ import annotations

from malscope.core.check import CheckOutcome, check
from malscope.core.context import CorrelationContext
from malscope.core.enums import CheckScope, ScoreCategory, Severity
from malscope.correlation import _common as kx


@check(
    id="CMB-005",
    slug="CMB.CHAIN.DECODED_EXECUTABLE",
    title="Decoded payload is an executable with strong findings",
    description=(
        "A decode finding (GEN-017/SCR-010/HTM-002) was escalated because the payload is "
        "executable, and the decoded child itself carries high/critical findings. CL 2.2, 4.5, "
        "4.21."
    ),
    recommendation="Analyse the decoded executable as the real payload; escalate.",
    applies_to=("*",),
    root_only=True,
    default_severity=Severity.CRITICAL,
    score_category=ScoreCategory.CAPABILITY,
    rule_ref="11.3/capability/layered_obfuscation",
    dedup_key="embedded_pe",
    attack=("T1027", "T1140"),
    scope=CheckScope.CORRELATION,
    checklist_ref="2.2, 4.5, 4.21",
)
def cmb_decoded_executable_payload(ctx: CorrelationContext) -> CheckOutcome:
    """Escalated decode finding + strong finding in its decoded child subtree."""
    for dec in kx.any_of(ctx, ["GEN-017", "SCR-010", "HTM-002"], ctx.subtree(), Severity.HIGH):
        scope: set[str] = set()
        for child in kx.decoded_children(ctx, dec.artifact_id):
            scope |= ctx.subtree(child)
        strong = [
            f
            for f in ctx.findings
            if not f.suppressed and f.artifact_id in scope and f.severity.rank >= Severity.HIGH.rank
        ]
        if strong:
            return kx.hit(ctx, [dec, sorted(strong, key=lambda f: f.ref)[0]])
    return CheckOutcome.passed()
