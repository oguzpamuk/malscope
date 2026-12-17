"""HTM-003: ClickFix / FakeCAPTCHA / FileFix - writing a command to the clipboard (catalog 8.14).

What/why: (a) a clipboard write API (``navigator.clipboard.writeText``,
``execCommand('copy')``, ``clipboardData.setData``) and either (b) the written
value (within a 2000-char window) holds a command (powershell, mshta,
``cmd /c``, ``curl|sh``, osascript, rundll32, certutil, ``iex`` ...) or (c) the
page instructs the user (``Win+R``, ``Ctrl+V``, "verify you are human",
"File Explorer address bar"). Requires (a) + ((b) or (c)).

Severity: high; critical when the clipboard value is a command (b) - pasting
a command via Win+R has no legitimate explanation.

FP: low - plain "copy" buttons need (b) or (c) to fire.
"""

from __future__ import annotations

from malscope.checks.htm import _common as hc
from malscope.checks.htm import _patterns as pt
from malscope.checks.scr import _common as cm
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import ScoreCategory, Severity
from malscope.core.models import Evidence


@check(
    id="HTM-003",
    slug="HTM.CLICKFIX.CLIPBOARD_COMMAND",
    title="ClickFix: command written to clipboard",
    description=(
        "The page writes to the clipboard and either the value is an OS command or the page "
        "instructs the user to paste it (Win+R, Ctrl+V, verify you are human). Critical when "
        "the clipboard value is a command. CL 4.21, 9.2."
    ),
    recommendation="Extract the clipboard command (cmdline child) and block the lure page.",
    applies_to=("html", "svg", "html_script", "hta"),
    default_severity=Severity.HIGH,
    score_category=ScoreCategory.CAPABILITY,
    rule_ref="11.3/capability/download_cradle",
    dedup_key="clickfix",
    attack=("T1204.004", "T1059.001", "T1218.005"),
    checklist_ref="4.21, 9.2",
)
def htm_clickfix(ctx: CheckContext) -> CheckOutcome:
    """Clipboard API + (command value or paste instruction)."""
    text = hc.page_text(ctx)
    clip = cm.find_all(ctx, pt.CLIPBOARD, text, max_hits=5)
    if not clip:
        return CheckOutcome.passed(patterns_evaluated=len(pt.CLIPBOARD))
    evidence: list[Evidence] = []
    command = False
    for m in clip:
        win = text[max(0, (m.offset or 0) - 2000) : (m.offset or 0) + 2000]
        cmd = pt.CLIP_COMMAND.search(win)
        command |= cmd is not None
        evidence.append(
            cm.match_evidence(ctx, m, text, location_kind=hc.LOC, raises=cmd is not None)
        )
        if cmd:
            evidence.append(
                cm.match_evidence(
                    ctx,
                    cm.Match(
                        "HTM_CF_COMMAND",
                        cmd.group(0),
                        (m.offset or 0) - min(2000, m.offset or 0) + cmd.start(),
                    ),
                    text,
                    location_kind=hc.LOC,
                    raises=True,
                )
            )
    instr = cm.find_all(ctx, pt.CLIP_INSTRUCTION, text, max_hits=2)
    if not command and not instr:
        return CheckOutcome.passed(
            patterns_evaluated=len(pt.CLIPBOARD) + len(pt.CLIP_INSTRUCTION) + 1
        )
    evidence += [cm.match_evidence(ctx, m, text, location_kind=hc.LOC) for m in instr]
    return cm.outcome(
        evidence,
        default=Severity.HIGH,
        severity=Severity.CRITICAL if command else None,
        reason="clipboard value is an OS command" if command else None,
        patterns_evaluated=len(pt.CLIPBOARD) + len(pt.CLIP_INSTRUCTION) + 1,
    )
