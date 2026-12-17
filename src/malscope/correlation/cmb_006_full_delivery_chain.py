"""CMB-006: Full delivery chain - download + execute + persistence/defense evasion (catalog 8.20).

What/why: download (SCR-004, OFF-004, PE-016 >= medium) AND execution
(SCR-006, OFF-003, LNK-001) on the same artifact or in a parent-child
relation (FP guard against installers) AND anywhere in the tree persistence
(SCR-012, STR-015, PE-015 >= medium) or defense evasion (SCR-008, SCR-013,
STR-016, PE-017). Three independent capabilities in one delivery chain.

Severity: critical. Chain scope: root only.

FP: low-medium - installers (mitigated by the same/parent-child rule).
"""

from __future__ import annotations

from malscope.core.check import CheckOutcome, check
from malscope.core.context import CorrelationContext, ProvisionalFinding
from malscope.core.enums import CheckScope, ScoreCategory, Severity
from malscope.correlation import _common as kx


def _related(ctx: CorrelationContext, a: str, b: str, parents: dict[str, str]) -> bool:
    return a == b or parents.get(a) == b or parents.get(b) == a


@check(
    id="CMB-006",
    slug="CMB.CHAIN.DOWNLOAD_EXEC_PERSIST",
    title="Full delivery chain: download + execute + persistence/evasion",
    description=(
        "Download and execution capabilities on the same or parent/child artifacts are "
        "combined with persistence or defense evasion in the same tree. CL 11.1."
    ),
    recommendation="Treat as malicious delivery chain; scope persistence on affected hosts.",
    applies_to=("*",),
    root_only=True,
    default_severity=Severity.CRITICAL,
    score_category=ScoreCategory.CAPABILITY,
    rule_ref="11.3/capability/download_cradle",
    dedup_key="download_exec",
    attack=("T1105", "T1059", "T1547.001", "T1562.001"),
    scope=CheckScope.CORRELATION,
    checklist_ref="11.1",
)
def cmb_full_delivery_chain(ctx: CorrelationContext) -> CheckOutcome:
    """(download ~ execute related) and (persistence or evasion)."""
    tree = ctx.subtree()
    parents = kx.parent_map(ctx)
    dl = kx.any_of(ctx, ["SCR-004", "OFF-004"], tree) + kx.any_of(
        ctx, ["PE-016"], tree, Severity.MEDIUM
    )
    ex = kx.any_of(ctx, ["SCR-006", "OFF-003", "LNK-001"], tree)
    pair: tuple[ProvisionalFinding, ProvisionalFinding] | None = next(
        ((d, e) for d in dl for e in ex if _related(ctx, d.artifact_id, e.artifact_id, parents)),
        None,
    )
    if pair is None:
        return CheckOutcome.passed()
    third = kx.any_of(ctx, ["SCR-012", "STR-015"], tree) + kx.any_of(
        ctx, ["PE-015"], tree, Severity.MEDIUM
    )
    third += kx.any_of(ctx, ["SCR-008", "SCR-013", "STR-016", "PE-017"], tree)
    if third:
        return kx.hit(ctx, [*pair, third[0]])
    return CheckOutcome.passed()
