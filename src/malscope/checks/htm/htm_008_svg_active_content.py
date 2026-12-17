"""HTM-008: Active content inside SVG (catalog 8.14).

What/why: ``<script``, ``on(load|error|click|mouseover|begin|end)=``,
``<foreignObject``, ``javascript:``/``data:text/html`` hrefs, remote ``<use
href=http...>``, ``<a href>`` with ``window.location``. SVG passes mail filters
as an "image"; scripted SVG is not a legitimate image.

Severity: medium; high when the SVG is a standalone file (root artifact, e.g.
an attachment) and its script redirects, uses ``atob`` or builds a Blob.

FP: low-medium - interactive SVG charts (rarely mail attachments).
"""

from __future__ import annotations

from malscope.checks.htm import _common as hc
from malscope.checks.htm import _patterns as pt
from malscope.checks.scr import _common as cm
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import ScoreCategory, Severity


@check(
    id="HTM-008",
    slug="HTM.SVG.ACTIVE_CONTENT",
    title="Active content inside SVG",
    description=(
        "The SVG contains script, event handlers, foreignObject or script/remote hrefs. "
        "Escalated when a standalone SVG redirects, decodes (atob) or builds a Blob. CL 4.22."
    ),
    recommendation="Block scripted SVG attachments; review the embedded script.",
    applies_to=("svg",),
    default_severity=Severity.MEDIUM,
    score_category=ScoreCategory.DELIVERY,
    dedup_key="smuggling",
    attack=("T1027.017", "T1059.007"),
    checklist_ref="4.22",
)
def htm_svg_active_content(ctx: CheckContext) -> CheckOutcome:
    """Active elements; standalone + redirect/atob/Blob escalates."""
    text = hc.page_text(ctx)
    matches = cm.find_all(ctx, pt.SVG_ACTIVE, text, max_hits=5)
    if not matches:
        return CheckOutcome.passed(patterns_evaluated=len(pt.SVG_ACTIVE))
    esc_m = pt.SVG_ESCALATE.search(text)
    esc = ctx.artifact.is_root and esc_m is not None
    evidence = [
        cm.match_evidence(
            ctx, cm.Match(m.pattern_id, m.value[:200], m.offset), text, location_kind=hc.LOC
        )
        for m in cm.dedupe(matches)
    ]
    if esc and esc_m:
        evidence.append(
            cm.match_evidence(
                ctx,
                cm.Match("HTM_SVG_ESCALATE", esc_m.group(0), esc_m.start()),
                text,
                location_kind=hc.LOC,
                raises=True,
            )
        )
    return cm.outcome(
        evidence,
        default=Severity.MEDIUM,
        severity=Severity.HIGH if esc else None,
        reason="standalone SVG script redirects, decodes or builds a Blob" if esc else None,
        patterns_evaluated=len(pt.SVG_ACTIVE) + 1,
    )
