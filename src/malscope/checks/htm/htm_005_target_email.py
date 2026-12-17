"""HTM-005: Target e-mail address embedded in URL / fragment (catalog 8.14).

What/why: a URL with ``#``, ``?email=``, ``?e=``, ``&u=`` followed by a plain
or base64-encoded e-mail address, or a JS e-mail literal used with
``window.location`` / auto-filled into a field (``.value = '...@...'``).
Personalised phishing pre-fills the victim's address. Evidence is masked
(NFR-04): ``<email:hash8@domain[.]tld>``.

Severity: medium.

FP: low.
"""

from __future__ import annotations

import re

from malscope.checks.htm import _common as hc
from malscope.checks.htm import _patterns as pt
from malscope.checks.scr import _common as cm
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import EvidenceForm, EvidenceKind, ScoreCategory, Severity
from malscope.core.models import Evidence, Location


def _decoded_email(value: str) -> str | None:
    if "@" in value:
        return value
    raw = cm.try_b64(value + "=" * (-len(value) % 4))
    if raw is None:
        return None
    text = raw.decode("utf-8", "replace")
    m = pt.EMAIL.fullmatch(text.strip())
    return m.group(0) if m else None


def _ev(pid: str, email: str, offset: int, encoded: bool) -> Evidence:
    return Evidence(
        form=EvidenceForm.PATTERN,
        value=hc.mask_email(email) + (" (base64)" if encoded else ""),
        kind=EvidenceKind.DECODED_STRING if encoded else EvidenceKind.STATIC_STRING,
        location=Location(kind=hc.LOC, offset=offset),
        pattern_id=pid,
        offsets=(offset,),
    )


@check(
    id="HTM-005",
    slug="HTM.PHISHING.TARGET_EMAIL",
    title="Target e-mail address embedded in URL or script",
    description=(
        "A URL parameter/fragment or a script carries the recipient's e-mail address (plain "
        "or base64), typical for personalised phishing. Values are masked. CL 4.21, 7.2."
    ),
    recommendation=(
        "Identify the targeted recipient from the original message, not from the report."
    ),
    applies_to=("html", "svg", "html_script"),
    default_severity=Severity.MEDIUM,
    score_category=ScoreCategory.DELIVERY,
    dedup_key="phishing_kit",
    attack=("T1566.002",),
    checklist_ref="4.21, 7.2",
)
def htm_target_email(ctx: CheckContext) -> CheckOutcome:
    """Masked e-mail evidence from URL params, fragments and JS fills."""
    text = hc.page_text(ctx)
    evidence: list[Evidence] = []
    for url in pt.URL.finditer(text):
        ctx.budget.check()
        for m in pt.URL_EMAIL_PARAM.finditer(url.group(0)):
            email = _decoded_email(m.group("val"))
            if email:
                evidence.append(
                    _ev("HTM_EMAIL_URL", email, url.start() + m.start(), "@" not in m.group("val"))
                )
        if len(evidence) >= 10:
            break
    for pid, regex in (
        ("HTM_EMAIL_FILL", pt.JS_EMAIL_FILL),
        ("HTM_EMAIL_LOCATION", pt.JS_EMAIL_LOCATION),
    ):
        for m in regex.finditer(text):
            if e := pt.EMAIL.search(m.group(0)):
                evidence.append(_ev(pid, e.group(0), m.start(), False))
                break
    return cm.outcome(evidence, default=Severity.MEDIUM, patterns_evaluated=3)


_ = re
