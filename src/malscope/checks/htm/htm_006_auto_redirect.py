"""HTM-006: Automatic redirect (catalog 8.14).

What/why: ``<meta http-equiv=refresh url=...>``, assignments to
``window/document/top/self.location``, ``location.replace/assign(``, or an
invisible ``<iframe src="http...">`` (width/height 0, display:none,
visibility:hidden). A local HTML attachment moving the user to a remote page.

Severity: low; medium when the target is a tunnel/dynamic-DNS/abusable
service host (STR-003/STR-004 categories) or a direct IP URL.

FP: high (low), medium (medium).
"""

from __future__ import annotations

from malscope.checks.htm import _common as hc
from malscope.checks.htm import _patterns as pt
from malscope.checks.scr import _common as cm
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import ScoreCategory, Severity


@check(
    id="HTM-006",
    slug="HTM.REDIRECT.AUTOMATIC",
    title="Automatic redirect",
    description=(
        "The page redirects automatically (meta refresh, location assignment/replace, hidden "
        "iframe). Escalated when the target is a tunnel/dynamic DNS/abused service or an IP "
        "URL. CL 4.21."
    ),
    recommendation="Collect the redirect target as IOC; check its reputation.",
    applies_to=("html", "svg", "html_script"),
    default_severity=Severity.LOW,
    score_category=ScoreCategory.DELIVERY,
    attack=("T1204.001",),
    checklist_ref="4.21",
)
def htm_auto_redirect(ctx: CheckContext) -> CheckOutcome:
    """Collect redirects; risky targets escalate."""
    text = hc.page_text(ctx)
    matches = cm.find_all(ctx, pt.REDIRECTS, text, max_hits=10)
    for fr in pt.HIDDEN_IFRAME.finditer(text):
        if pt.HIDDEN_STYLE.search(fr.group(0)):
            matches.append(cm.Match("HTM_RED_HIDDEN_IFRAME", fr.group(0)[:300], fr.start()))
    evidence = []
    risky = False
    for m in cm.dedupe(matches):
        r = bool(pt.IP_URL.search(m.value) or pt.RISKY_HOST.search(m.value))
        risky |= r
        evidence.append(cm.match_evidence(ctx, m, text, location_kind=hc.LOC, raises=r))
    return cm.outcome(
        evidence,
        default=Severity.LOW,
        severity=Severity.MEDIUM if risky else None,
        reason="redirect target is an IP URL or a tunnel/abusable service host" if risky else None,
        patterns_evaluated=len(pt.REDIRECTS) + 1,
    )
