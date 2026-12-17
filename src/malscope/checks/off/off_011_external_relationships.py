"""OFF-011: External relationships (oleObject / frame / image / hyperlink) (catalog 8.7).

What/why: every ``TargetMode="External"`` relationship. ``hyperlink`` and
``image`` targets are low (very common); ``oleObject``, ``frame``,
``subDocument``, ``externalLinkPath`` types or UNC/WebDAV targets are medium
(remote content loading, NTLM leak).

Severity: low; medium as described above.

FP: high (hyperlinks), medium (others).
"""

from __future__ import annotations

from malscope.checks.off import _common as oc
from malscope.checks.scr import _common as cm
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import ScoreCategory, Severity
from malscope.core.modelkeys import OOXML

_MEDIUM_TYPES = frozenset({"oleobject", "frame", "subdocument", "externallinkpath"})


@check(
    id="OFF-011",
    slug="OFF.OOXML.EXTERNAL_RELATIONSHIP",
    title="External relationships",
    description=(
        "The package references external targets. Escalated for oleObject/frame/subDocument/"
        "externalLinkPath types and UNC/WebDAV targets. CL 4.6 D."
    ),
    recommendation="Review external targets; UNC targets leak NTLM when the document opens.",
    applies_to=("ooxml",),
    default_severity=Severity.LOW,
    score_category=ScoreCategory.CAPABILITY,
    dedup_key="remote_content",
    suppresses=("STR-010",),
    attack=("T1221", "T1187"),
    models=(OOXML,),
    checklist_ref="4.6 D",
)
def off_external_relationships(ctx: CheckContext) -> CheckOutcome:
    """List external relationships; risky types/targets escalate."""
    model = ctx.model(OOXML)
    evidence = []
    medium = False
    for r in model.relationships:
        if not r.external:
            continue
        t = r.target.strip()
        risky = (
            oc.rel_short_type(r) in _MEDIUM_TYPES
            or t.startswith("\\\\")
            or "davwwwroot" in t.lower()
            or (t.lower().startswith("file://") and cm.unc_host(t) is not None)
        )
        medium |= risky
        evidence.append(oc.rel_evidence(r, raises=risky))
    return cm.outcome(
        evidence,
        default=Severity.LOW,
        severity=Severity.MEDIUM if medium else None,
        reason=(
            "oleObject/frame/subDocument/externalLinkPath relationship or UNC/WebDAV target"
            if medium
            else None
        ),
    )
