"""SCR-005: Download and execute in a single expression (catalog 8.12).

What/why: ``IEX (New-Object Net.WebClient).DownloadString(...)``,
``iwr ... | iex``, ``curl ... | sh``, ``mshta http://``, Squiblydoo
(``regsvr32 /i:http ... scrobj.dll``), ``msiexec /i http://`` or, inside one
VBS/JS function body, XMLHTTP + responseBody/SaveToFile + Run/Exec.
Executing downloaded content directly is an override-class indicator (CL 11.2).

Severity: critical. Base selection (not a downgrade): when every matched URL
host is in ``installer_allowlist`` (official one-liners such as Chocolatey,
rustup) the finding is high and the reason is stated.

FP: low-medium - official installer one-liners (handled by the allowlist).
"""

from __future__ import annotations

from itertools import pairwise

from malscope.checks.scr import _common as cm
from malscope.checks.scr import _patterns as pt
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import ScoreCategory, Severity
from malscope.core.modelkeys import SCRIPT
from malscope.core.models import Evidence

_MAX_BODY = 20_000


def _function_bodies(text: str) -> list[tuple[int, str]]:
    """Split text at Sub/Function/function starts (bounded segments)."""
    starts = [m.start() for m in pt.FUNC_SPLIT.finditer(text)]
    bounds = [0, *starts, len(text)]
    return [(a, text[a : min(b, a + _MAX_BODY)]) for a, b in pairwise(bounds) if b > a]


@check(
    id="SCR-005",
    slug="SCR.NET.DOWNLOAD_EXECUTE",
    title="Download and execute in a single expression",
    description=(
        "A single expression downloads remote content and executes it (IEX+DownloadString, "
        "iwr|iex, curl|sh, mshta URL, regsvr32 scrobj, msiexec URL, or XMLHTTP+save+run in one "
        "function). Override-class indicator (CL 11.2). CL 4.5, 11.2."
    ),
    recommendation=(
        "Treat as malicious unless the host is an approved installer source; collect the URL "
        "and escalate."
    ),
    # "text": short scripts below the language threshold (ANL-03).
    applies_to=("script_group", "text"),
    default_severity=Severity.CRITICAL,
    score_category=ScoreCategory.CAPABILITY,
    rule_ref="11.3/capability/download_cradle",
    dedup_key="download_exec",
    suppresses=("SCR-003", "SCR-004"),
    attack=("T1059", "T1105"),
    models=(SCRIPT,),
    checklist_ref="4.5, 11.2",
)
def scr_download_execute(ctx: CheckContext) -> CheckOutcome:
    """Find one-expression download+execute chains; apply the installer allowlist."""
    matches, raw = cm.scan_script(ctx, pt.DOWNLOAD_EXECUTE)
    evidence: list[Evidence] = []
    allowed_all = True
    for m in cm.dedupe(matches):
        evidence.append(cm.match_evidence(ctx, m, raw))
        url = pt.URL.search(cm.match_window(raw, m))
        allowed_all &= bool(url) and cm.url_host_allowed(
            url.group(0) if url else "", ctx.settings.installer_allowlist
        )
    for offset, body in _function_bodies(cm.bounded(raw)):
        ctx.budget.check()
        fetch, save, run = (p.search(body) for p in (pt.DLX_G_FETCH, pt.DLX_G_SAVE, pt.DLX_G_RUN))
        if fetch and save and run:
            for pid, hit in (
                ("SCR_DLX_G_FETCH", fetch),
                ("SCR_DLX_G_SAVE", save),
                ("SCR_DLX_G_RUN", run),
            ):
                evidence.append(
                    cm.match_evidence(ctx, cm.Match(pid, hit.group(0), offset + hit.start()), raw)
                )
            allowed_all = False
    if not evidence:
        return CheckOutcome.passed(patterns_evaluated=len(pt.DOWNLOAD_EXECUTE) + 1)
    return cm.outcome(
        evidence,
        default=Severity.CRITICAL,
        severity=Severity.HIGH if allowed_all else None,
        reason=(
            "all download hosts are in installer_allowlist (base selection)"
            if allowed_all
            else None
        ),
        patterns_evaluated=len(pt.DOWNLOAD_EXECUTE) + 1,
    )
