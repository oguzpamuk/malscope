"""SCR-004: Download cradle (catalog 8.12).

What/why: expressions able to fetch remote content (``Net.WebClient``,
``Invoke-WebRequest``, ``MSXML2.XMLHTTP``, ``curl -o``, ``certutil -urlcache``,
``bitsadmin /transfer``, ``urllib.request.urlopen`` ...). ``XMLHttpRequest``
counts only in a WSH context (``ActiveXObject`` present). URLs on the same
line are added as evidence.

Severity: medium - remote payload retrieval capability; installers and
update scripts do the same. High when the same script also starts a process
with a hidden window (``Start-Process``/``saps ... -WindowStyle Hidden`` incl.
``-Wi h``, ``:Hidden``, ``'Hidden'``; WSH ``.Run cmd, 0``/``vbHide`` as the
second argument in a WSH context; ``CreateNoWindow = $true``,
``WindowStyle = Hidden``): download plus hidden execution is the dropper
pattern, split over several statements so SCR-005 does not see it. A hidden
``msiexec`` launch (managed deployment) and visible installers stay medium.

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

_MAX_ANCHORS = 2000


def hidden_run(text: str) -> cm.Match | None:
    """First hidden process start in ``text`` (not a hidden ``msiexec``), else ``None``.

    Anchors are located with a cheap pattern (at most 2000), then the
    PowerShell / WSH / .NET tail is matched at each anchor only.
    """
    wsh = pt.WSH_CONTEXT.search(text) is not None
    for n, anchor in enumerate(pt.HIDDEN_ANCHOR.finditer(text)):
        if n >= _MAX_ANCHORS:
            return None
        word = anchor.group(0).lower()
        if word in ("start-process", "saps"):
            tail = pt.HIDDEN_PS_TAIL.match(text, anchor.start())
        elif word == ".run":
            tail = pt.HIDDEN_WSH_TAIL.match(text, anchor.start()) if wsh else None
        else:
            tail = pt.HIDDEN_NET_TAIL.match(text, anchor.start())
        if tail is None:
            continue
        line_end = text.find("\n", tail.end())
        line = text[anchor.start() : line_end if line_end != -1 else len(text)]
        if pt.HIDDEN_INSTALLER.search(line[:400]):
            continue
        return cm.Match("SCR_DL_HIDDEN_RUN", tail.group(0), anchor.start())
    return None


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
    hidden = hidden_run(cm.bounded(raw)) if evidence else None
    if hidden is not None:
        # second item: the summary sent to the AI keeps only the first few
        evidence.insert(1, cm.match_evidence(ctx, hidden, raw))
    return cm.outcome(
        evidence,
        default=Severity.MEDIUM,
        severity=Severity.HIGH if hidden is not None else None,
        reason="download plus a process started with a hidden window" if hidden else None,
        patterns_evaluated=len(patterns) + 1,
    )
