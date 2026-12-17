"""SCR-004: Download cradle (catalog 8.12).

What/why: expressions able to fetch remote content (``Net.WebClient``,
``Invoke-WebRequest``, ``MSXML2.XMLHTTP``, ``curl -o``, ``certutil -urlcache``,
``bitsadmin /transfer``, ``urllib.request.urlopen`` ...). ``XMLHttpRequest``
counts only in a WSH context (``ActiveXObject`` present). URLs on the same
line are added as evidence.

Severity: medium - remote payload retrieval capability; installers and
update scripts do the same.

FP: medium - installation and update scripts.
"""

from __future__ import annotations

from malscope.checks.scr import _common as cm
from malscope.checks.scr import _patterns as pt
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import EvidenceForm, ScoreCategory, Severity
from malscope.core.modelkeys import SCRIPT
from malscope.core.models import Evidence


@check(
    id="SCR-004",
    slug="SCR.NET.DOWNLOAD_CRADLE",
    title="Download cradle in script",
    description=(
        "The script contains an expression able to download remote content (WebClient, "
        "Invoke-WebRequest, XMLHTTP, WinHttp, curl/wget, certutil, bitsadmin, urllib). CL 4.5."
    ),
    recommendation="Extract the URLs (IOC list) and check what the downloaded content is used for.",
    # "text": short scripts below the language threshold (ANL-03).
    applies_to=("script_group", "text"),
    default_severity=Severity.MEDIUM,
    score_category=ScoreCategory.CAPABILITY,
    rule_ref="11.3/capability/download_cradle",
    dedup_key="download_exec",
    suppresses=("STR-011",),
    attack=("T1105",),
    models=(SCRIPT,),
    checklist_ref="4.5",
)
def scr_download_cradle(ctx: CheckContext) -> CheckOutcome:
    """Collect download expressions and the URL on the same line."""
    patterns = dict(pt.DOWNLOAD)
    raw, _ = cm.script_texts(ctx)
    if pt.ACTIVEX.search(cm.bounded(raw)):
        patterns["SCR_DL_XHR_WSH"] = pt.XHR
    matches, raw = cm.scan_script(ctx, patterns)
    evidence: list[Evidence] = []
    for m in cm.dedupe(matches):
        ev = cm.match_evidence(ctx, m, raw)
        evidence.append(ev)
        url = pt.URL.search(cm.match_window(raw, m))
        if url:
            evidence.append(
                Evidence(
                    form=EvidenceForm.STRING, value=url.group(0), kind=ev.kind, location=ev.location
                )
            )
    return cm.outcome(evidence, default=Severity.MEDIUM, patterns_evaluated=len(patterns))
