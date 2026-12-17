"""CMB-003: LNK -> LOLBin chain inside a container (catalog 8.20).

What/why: a LNK with LNK-001 (LOLBin target) that has an archive/disk image
ancestor AND one of: ARC-006 (hidden file) on that container, LNK-002
(padding) or LNK-005 (appended data) on the LNK, or SCR-004/SCR-005 in the
LNK's subtree (its ``cmdline`` child). Qakbot/IcedID/BumbleBee-style ISO/ZIP ->
LNK -> LOLBin chain (PRD UC-02).

Severity: critical. Chain scope: root only.

FP: low.
"""

from __future__ import annotations

from malscope.core.check import CheckOutcome, check
from malscope.core.context import CorrelationContext
from malscope.core.enums import CheckScope, ScoreCategory, Severity
from malscope.correlation import _common as kx


@check(
    id="CMB-003",
    slug="CMB.CHAIN.CONTAINER_LNK_LOLBIN",
    title="Container -> LNK -> LOLBin chain",
    description=(
        "A shortcut inside an archive/disk image launches a LOLBin and is backed by a hidden "
        "file in the container, argument padding, appended data or a download command. "
        "CL 4.11, 9.2."
    ),
    recommendation="Treat the delivery chain as malicious; analyse the hidden loader.",
    applies_to=("*",),
    root_only=True,
    default_severity=Severity.CRITICAL,
    score_category=ScoreCategory.DELIVERY,
    rule_ref="11.3/delivery/container_executable",
    dedup_key="container_exec",
    attack=("T1204.002", "T1553.005", "T1218"),
    scope=CheckScope.CORRELATION,
    checklist_ref="4.11, 9.2",
)
def cmb_container_lnk_chain(ctx: CorrelationContext) -> CheckOutcome:
    """Search each LNK-001 finding for a container ancestor and support."""
    for lnk in kx.any_of(ctx, ["LNK-001"], ctx.subtree()):
        containers = [
            a for a in kx.ancestors(ctx, lnk.artifact_id) if kx.real_type(ctx, a) in kx.CONTAINERS
        ]
        if not containers:
            continue
        support = kx.any_of(ctx, ["ARC-006"], frozenset(containers))
        support += kx.any_of(ctx, ["LNK-002", "LNK-005"], frozenset({lnk.artifact_id}))
        support += kx.any_of(ctx, ["SCR-004", "SCR-005"], ctx.subtree(lnk.artifact_id))
        if support:
            return kx.hit(ctx, [lnk, support[0]])
    return CheckOutcome.passed()
