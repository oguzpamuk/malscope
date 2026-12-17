"""Helpers for CMB correlation checks (WP-4).

CMB checks never see sample bytes: they read only ``ProvisionalFinding``
objects (after suppression) and the artifact tree of a
:class:`~malscope.core.context.CorrelationContext`.
"""

from __future__ import annotations

from collections.abc import Iterable

from malscope.core.check import CheckOutcome
from malscope.core.context import CorrelationContext, ProvisionalFinding
from malscope.core.enums import Severity
from malscope.core.filetypes import GROUPS, FileType
from malscope.core.models import FindingDraft

CONTAINERS: frozenset[FileType] = GROUPS["archive"] | GROUPS["diskimage"]


def any_of(
    ctx: CorrelationContext,
    check_ids: Iterable[str],
    scope: frozenset[str] | None,
    min_severity: Severity = Severity.INFO,
) -> list[ProvisionalFinding]:
    """Active findings of any of ``check_ids`` within ``scope`` (sorted by ref)."""
    out: list[ProvisionalFinding] = []
    for cid in check_ids:
        out += ctx.active(cid, artifact_ids=scope, min_severity=min_severity)
    return sorted(out, key=lambda f: f.ref)


def parent_map(ctx: CorrelationContext) -> dict[str, str]:
    """``artifact_id -> parent artifact_id`` from the tree (first occurrence wins)."""
    node_art = {n.node_id: n.artifact_id for n in ctx.tree}
    out: dict[str, str] = {}
    for n in ctx.tree:
        if n.parent_node_id is not None and n.artifact_id not in out:
            out[n.artifact_id] = node_art[n.parent_node_id]
    return out


def ancestors(ctx: CorrelationContext, artifact_id: str) -> list[str]:
    """Ancestor artifact ids, nearest first (cycle-safe)."""
    parents = parent_map(ctx)
    out: list[str] = []
    cur = parents.get(artifact_id)
    while cur is not None and cur not in out:
        out.append(cur)
        cur = parents.get(cur)
    return out


def children(ctx: CorrelationContext, artifact_id: str) -> frozenset[str]:
    """Direct child artifact ids."""
    return frozenset(a for a, p in parent_map(ctx).items() if p == artifact_id)


def decoded_children(ctx: CorrelationContext, artifact_id: str) -> frozenset[str]:
    """Direct children produced by a decode step (node extraction decode chain)."""
    node_art = {n.node_id: n.artifact_id for n in ctx.tree}
    return frozenset(
        n.artifact_id
        for n in ctx.tree
        if n.parent_node_id is not None
        and node_art.get(n.parent_node_id) == artifact_id
        and n.extraction is not None
        and n.extraction.is_decoded
    )


def real_type(ctx: CorrelationContext, artifact_id: str) -> FileType | None:
    """Real type of an artifact in the tree."""
    art = ctx.artifacts.get(artifact_id)
    return art.real_type if art is not None else None


def hit(ctx: CorrelationContext, findings: Iterable[ProvisionalFinding]) -> CheckOutcome:
    """Cite unique findings (ordered by ref) as ``finding_ref`` evidence."""
    uniq = sorted({f.ref: f for f in findings}.values(), key=lambda f: f.ref)
    draft = ctx.cite(*uniq[:20])
    return CheckOutcome.hit(FindingDraft(evidence=draft.evidence))


def has_ancestor_of_group(ctx: CorrelationContext, group: str) -> bool:
    """True if any ancestor of the current artifact belongs to ``GROUPS[group]``.

    Chain checks that apply to a container-like type (e.g. ``office``) use this
    so that a nested instance (``vbaProject.bin`` inside a ``.docm``) does not
    repeat the finding already reported on the outermost document.
    """
    members = GROUPS[group]
    return any(real_type(ctx, a) in members for a in ancestors(ctx, ctx.artifact.id))
