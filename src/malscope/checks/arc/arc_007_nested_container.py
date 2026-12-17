"""ARC-007: Nested archive / container (catalog 8.13).

What/why: a child (or an entry by extension) that is itself an archive or disk
image. Nesting is used to break MOTW propagation (CVE-2025-0411) and to evade
filters. Nesting depth = container ancestors + this container + the inner one.

Severity: low; medium when an inner container entry is encrypted or the
nesting depth is >= 3.

FP: medium - backup archives.
"""

from __future__ import annotations

from malscope.checks.arc import _common as ac
from malscope.checks.scr import _common as cm
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import ScoreCategory, Severity
from malscope.core.modelkeys import ARCHIVE
from malscope.core.models import Evidence


@check(
    id="ARC-007",
    slug="ARC.CONTAINER.NESTED",
    title="Nested archive / container",
    description=(
        "The container holds another archive or disk image. Escalated when the inner "
        "container is encrypted or the nesting depth reaches three. CL 4.12, 9.1."
    ),
    recommendation="Follow the container chain; check whether MOTW would propagate.",
    applies_to=("archive", "diskimage"),
    default_severity=Severity.LOW,
    score_category=ScoreCategory.DELIVERY,
    attack=("T1027", "T1553.005"),
    models=(ARCHIVE,),
    checklist_ref="4.12, 9.1",
    params={"min_depth": 3},
)
def arc_nested_container(ctx: CheckContext) -> CheckOutcome:
    """Inner containers by child type or entry extension."""
    listing = ctx.model(ARCHIVE)
    evidence: list[Evidence] = []
    inner_types: list[str] = []
    child_names = set()
    for child in ctx.children:
        if child.real_type in cm.CONTAINER_TYPES:
            child_names.add(child.name_display)
            inner_types.append(child.real_type.value)
            evidence.append(cm.child_evidence(child))
    encrypted = False
    for e in ac.files(listing.entries):
        if (
            cm.ext_of(e.name_display) or ""
        ) in cm.ARCHIVE_EXT and e.name_display not in child_names:
            encrypted |= e.encrypted
            inner_types.append((cm.ext_of(e.name_display) or "?")[1:])
            evidence.append(
                ac.entry_evidence(
                    e, listing.format, "encrypted" if e.encrypted else "", raises=e.encrypted
                )
            )
    if not evidence:
        return CheckOutcome.passed()
    depth = ctx.features.container_depth + 2
    chain = [t.value for t in reversed(ctx.features.ancestor_types) if t in cm.CONTAINER_TYPES]
    chain += [ctx.real_type.value, inner_types[0]]
    evidence.append(cm.metric_evidence(f"chain={' > '.join(chain)} depth={depth}"))
    deep = depth >= ctx.param("min_depth", 3)
    reason = None
    if encrypted:
        reason = "inner container is encrypted"
    elif deep:
        reason = f"nesting depth {depth}"
    return cm.outcome(
        evidence, default=Severity.LOW, severity=Severity.MEDIUM if reason else None, reason=reason
    )
