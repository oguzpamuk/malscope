"""CMB-010: Low coverage - packed/encrypted and little visibility (catalog 8.20).

What/why: somewhere in the tree a visibility-limiting finding (PE-001,
ELF-003, NET-001, NET-007, PE-034, or encryption findings ARC-004, OFF-016,
PDF-012) AND no active high/critical finding at all. States explicitly that
"no finding" means "no visibility"; feeds the ``inconclusive`` verdict and the
``low`` score confidence. CorrelationContext carries findings only, so
``skipped:encrypted`` results are represented by the encryption findings.

Severity: info - no score contribution. Chain scope: root only.

FP: not applicable.
"""

from __future__ import annotations

from malscope.core.check import CheckOutcome, check
from malscope.core.context import CorrelationContext
from malscope.core.enums import CheckScope, ScoreCategory, Severity
from malscope.correlation import _common as kx

_LIMITERS = ("PE-001", "ELF-003", "NET-001", "NET-007", "PE-034", "ARC-004", "OFF-016", "PDF-012")


@check(
    id="CMB-010",
    slug="CMB.COVERAGE.LOW_VISIBILITY",
    title="Low visibility: packed/encrypted content without strong findings",
    description=(
        "Packing, unsupported runtimes or encryption limited the analysis and no high or "
        "critical finding exists; absence of findings reflects missing visibility. CL 11.1, 12.1."
    ),
    recommendation="Escalate to unpacking/decryption or dynamic analysis before concluding.",
    applies_to=("*",),
    root_only=True,
    default_severity=Severity.INFO,
    score_category=ScoreCategory.META,
    scope=CheckScope.CORRELATION,
    checklist_ref="11.1, 12.1",
)
def cmb_low_visibility(ctx: CorrelationContext) -> CheckOutcome:
    """Visibility limiter present and no high/critical finding in the tree."""
    tree = ctx.subtree()
    limiters = kx.any_of(ctx, _LIMITERS, tree)
    if not limiters:
        return CheckOutcome.passed()
    strong = [
        f
        for f in ctx.findings
        if not f.suppressed and f.artifact_id in tree and f.severity.rank >= Severity.HIGH.rank
    ]
    if strong:
        return CheckOutcome.passed()
    return kx.hit(ctx, limiters)
