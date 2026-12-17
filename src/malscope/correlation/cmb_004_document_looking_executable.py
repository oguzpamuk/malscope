"""CMB-004: Document-looking executable (catalog 8.20).

What/why: on the same artifact (a) GEN-001 high, GEN-002 high, GEN-003 or
LNK-007 AND (b) PE-025 (document icon), PE-028 (unsigned), PE-001 (packer),
GEN-013 (padding) or SCR-005/SCR-004. Because SCR checks never run on the LNK
itself but on its ``cmdline`` child, SCR-004/005 are also accepted on direct
children of the artifact (WP-4 interpretation). PRD UC-01 ``invoice.pdf.exe``.

Severity: critical. Evaluated on every artifact.

FP: low.
"""

from __future__ import annotations

from malscope.core.check import CheckOutcome, check
from malscope.core.context import CorrelationContext
from malscope.core.enums import CheckScope, ScoreCategory, Severity
from malscope.correlation import _common as kx


@check(
    id="CMB-004",
    slug="CMB.MASQUERADE.DOCUMENT_EXECUTABLE",
    title="Document-looking executable",
    description=(
        "Extension deception (type mismatch, double extension, RTLO, LNK name mismatch) is "
        "combined with an independent executable signal (document icon, unsigned, packer, "
        "padding, download command). CL 3.2, 11.3."
    ),
    recommendation="Treat as masquerading malware; do not open; escalate.",
    applies_to=("*",),
    default_severity=Severity.CRITICAL,
    score_category=ScoreCategory.DELIVERY,
    rule_ref="11.3/delivery/ext_mismatch",
    dedup_key="masquerade",
    attack=("T1036.007", "T1036.008"),
    scope=CheckScope.CORRELATION,
    checklist_ref="3.2, 11.3",
)
def cmb_document_looking_executable(ctx: CorrelationContext) -> CheckOutcome:
    """Deception finding + second signal on the same artifact."""
    here = frozenset({ctx.artifact.id})
    deception = kx.any_of(ctx, ["GEN-001", "GEN-002"], here, Severity.HIGH)
    deception += kx.any_of(ctx, ["GEN-003", "LNK-007"], here)
    if not deception:
        return CheckOutcome.passed()
    second = kx.any_of(ctx, ["PE-025", "PE-028", "PE-001", "GEN-013", "SCR-005", "SCR-004"], here)
    second += kx.any_of(ctx, ["SCR-005", "SCR-004"], kx.children(ctx, ctx.artifact.id))
    if second:
        return kx.hit(ctx, [deception[0], second[0]])
    return CheckOutcome.passed()
