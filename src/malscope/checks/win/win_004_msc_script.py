"""WIN-004: MSC with embedded script or GrimResource (catalog 8.15).

What/why: an ``<MMC_ConsoleFile>`` whose ``StringTable`` holds ``<script``,
``javascript:``, ``vbscript:``, ``ActiveXObject``, ``MMC20.Application``,
``ExecuteShellCommand`` or ``Document.ActiveView``; or any reference to
``res://apds.dll/redirect.html`` (GrimResource). Legitimate consoles do not
contain script.

Severity: high; critical for the GrimResource reference (exploit-only).

FP: low.
"""

from __future__ import annotations

from malscope.checks.scr import _common as cm
from malscope.checks.win import _patterns as pt
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import ScoreCategory, Severity
from malscope.core.modelkeys import TEXT


@check(
    id="WIN-004",
    slug="WIN.MSC.SCRIPT_GRIMRESOURCE",
    title="MSC console with embedded script or GrimResource",
    description=(
        "The MMC console file embeds script or command execution strings in its StringTable, "
        "or references res://apds.dll/redirect.html (GrimResource, critical). CL 4.16."
    ),
    recommendation="Treat as code execution; review the embedded script (html_script child).",
    applies_to=("msc",),
    default_severity=Severity.HIGH,
    score_category=ScoreCategory.CAPABILITY,
    rule_ref="11.3/capability/autoexec_doc",
    dedup_key="autoexec",
    attack=("T1218.014", "T1203"),
    models=(TEXT,),
    checklist_ref="4.16",
)
def win_msc_script(ctx: CheckContext) -> CheckOutcome:
    """Script strings in StringTable; GrimResource escalates."""
    text = cm.bounded(ctx.model(TEXT).text)
    if not pt.MSC_ROOT.search(text):
        return CheckOutcome.passed()
    matches: list[cm.Match] = []
    for table in pt.MSC_STRINGTABLE.finditer(text):
        body = table.group("body")
        base = table.start("body")
        for pid, regex in sorted(pt.MSC_SCRIPT.items()):
            if m := regex.search(body):
                matches.append(cm.Match(pid, m.group(0), base + m.start()))
    grim = pt.GRIMRESOURCE.search(text)
    if grim:
        matches.append(cm.Match("WIN_MSC_GRIMRESOURCE", grim.group(0), grim.start()))
    evidence = [
        cm.match_evidence(ctx, m, text, raises=m.pattern_id == "WIN_MSC_GRIMRESOURCE")
        for m in cm.dedupe(matches)
    ]
    return cm.outcome(
        evidence,
        default=Severity.HIGH,
        severity=Severity.CRITICAL if grim else None,
        reason="GrimResource reference res://apds.dll/redirect.html" if grim else None,
        patterns_evaluated=len(pt.MSC_SCRIPT) + 1,
    )
