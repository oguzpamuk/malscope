"""CMB-009: Packed + unsigned + injection/loader (catalog 8.20).

What/why: on the same PE: (PE-001, PE-003 >= medium, or PE-007) AND PE-028
AND (PE-009, PE-010, PE-037 >= medium, PE-017 or NET-002). The CL 11.1
"packed + unsigned" Suspicious example strengthened by a capability.

Severity: high - not critical because the loaded content is not statically
visible (CL G6).

FP: medium - protected legitimate games/licensing software.
"""

from __future__ import annotations

from malscope.core.check import CheckOutcome, check
from malscope.core.context import CorrelationContext
from malscope.core.enums import CheckScope, ScoreCategory, Severity
from malscope.correlation import _common as kx


@check(
    id="CMB-009",
    slug="CMB.PE.PACKED_UNSIGNED_LOADER",
    title="Packed, unsigned PE with injection/loader capability",
    description=(
        "The same PE is packed (or has minimal imports), is unsigned and shows injection, "
        "shellcode-loading or reflective-loading capability. CL 11.1."
    ),
    recommendation="Unpack in an isolated environment; escalate to reverse engineering.",
    applies_to=("pe_group",),
    default_severity=Severity.HIGH,
    score_category=ScoreCategory.STRUCTURE,
    dedup_key="packer",
    attack=("T1027.002", "T1055"),
    scope=CheckScope.CORRELATION,
    checklist_ref="11.1",
)
def cmb_packed_unsigned_loader(ctx: CorrelationContext) -> CheckOutcome:
    """Packer + unsigned + loader capability on one PE."""
    here = frozenset({ctx.artifact.id})
    packed = kx.any_of(ctx, ["PE-001", "PE-007"], here) + kx.any_of(
        ctx, ["PE-003"], here, Severity.MEDIUM
    )
    unsigned = kx.any_of(ctx, ["PE-028"], here)
    loader = kx.any_of(ctx, ["PE-009", "PE-010", "PE-017", "NET-002"], here)
    loader += kx.any_of(ctx, ["PE-037"], here, Severity.MEDIUM)
    if packed and unsigned and loader:
        return kx.hit(ctx, [packed[0], unsigned[0], loader[0]])
    return CheckOutcome.passed()
