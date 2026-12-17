"""HTM-004: Credential form submitted to an external target (catalog 8.14).

What/why: a password input together with an external ``<form action=
"http(s)://...">``, a JS POST (``fetch``, ``XMLHttpRequest``, ``$.ajax/$.post``)
or ``api.telegram.org/bot``. A local HTML file sending a password to a remote
server is a credential phishing kit.

Severity: medium; high when the target is the Telegram bot API, or the page
(a local attachment) carries a brand name in title/text plus a hot-linked
external logo image.

FP: low-medium - saved copies of real login pages.
"""

from __future__ import annotations

from malscope.checks.htm import _common as hc
from malscope.checks.htm import _patterns as pt
from malscope.checks.scr import _common as cm
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import ScoreCategory, Severity
from malscope.core.modelkeys import HTML, TEXT
from malscope.core.models import Evidence


@check(
    id="HTM-004",
    slug="HTM.PHISHING.CREDENTIAL_FORM",
    title="Credential form posting to an external target",
    description=(
        "The page holds a password field and sends the form to an external URL, via script "
        "POST or to the Telegram bot API. Escalated for Telegram targets or brand-imitating "
        "local pages. CL 4.21."
    ),
    recommendation="Block the collection endpoint; treat recipients as phishing targets.",
    applies_to=("html", "svg"),
    default_severity=Severity.MEDIUM,
    score_category=ScoreCategory.CAPABILITY,
    rule_ref="11.3/capability/credential_theft",
    dedup_key="phishing_kit",
    suppresses=("STR-005",),
    attack=("T1566.002", "T1056.003"),
    models=(HTML, TEXT),
    checklist_ref="4.21",
)
def htm_credential_form(ctx: CheckContext) -> CheckOutcome:
    """Password input + external submission; Telegram or brand lure escalates."""
    html = ctx.model(HTML)
    text = cm.bounded(ctx.model(TEXT).text)
    pwd = pt.PASSWORD_INPUT.search(text)
    if not pwd and not any(has_pwd for _, has_pwd in html.forms):
        return CheckOutcome.passed(patterns_evaluated=4)
    evidence: list[Evidence] = []
    for action, has_pwd in html.forms:
        if has_pwd and action and action.lower().startswith(("http://", "https://")):
            evidence.append(cm.field_evidence("form.action", action, location=None))
    if not evidence and (m := pt.FORM_EXTERNAL.search(text)):
        evidence.append(
            cm.match_evidence(
                ctx, cm.Match("HTM_PH_FORM_EXT", m.group(0), m.start()), text, location_kind=hc.LOC
            )
        )
    post = pt.JS_POST.search(text)
    if post:
        evidence.append(
            cm.match_evidence(
                ctx,
                cm.Match("HTM_PH_JS_POST", post.group(0), post.start()),
                text,
                location_kind=hc.LOC,
            )
        )
    tg = pt.TELEGRAM.search(text)
    if tg:
        evidence.append(
            cm.match_evidence(
                ctx,
                cm.Match("HTM_PH_TELEGRAM", tg.group(0), tg.start()),
                text,
                location_kind=hc.LOC,
                raises=True,
            )
        )
    if not evidence:
        return CheckOutcome.passed(patterns_evaluated=4)
    brand = pt.BRAND.search(html.title or "") or pt.BRAND.search(text)
    logo = pt.EXT_IMG.search(text)
    lure = bool(brand and logo)
    if lure and brand and logo:
        evidence.append(cm.field_evidence("brand", brand.group(0), raises=True))
        evidence.append(
            cm.match_evidence(
                ctx,
                cm.Match("HTM_PH_EXT_LOGO", logo.group(0), logo.start()),
                text,
                location_kind=hc.LOC,
                raises=True,
            )
        )
    reason = (
        "form target is the Telegram bot API"
        if tg
        else ("brand lure with hot-linked logo in a local page" if lure else None)
    )
    return cm.outcome(
        evidence,
        default=Severity.MEDIUM,
        severity=Severity.HIGH if reason else None,
        reason=reason,
        patterns_evaluated=4,
    )
