"""SCR-006: LOLBin / proxy execution from a script (catalog 8.12).

What/why: command-shaped LOLBin invocations (STR-011 list) plus script-specific
call forms (``WScript.Shell.Run "powershell..."``, ``Start-Process cmd``,
``subprocess.Popen(["cmd"...``, ``os.system(``). Proxy execution is used for
defense evasion and chaining.

Severity: medium; high when the LOLBin argument holds a URL or an interpreter
chain (``cmd /c powershell``, ``mshta vbscript:``).

FP: medium - administration scripts.
"""

from __future__ import annotations

from malscope.checks.scr import _common as cm
from malscope.checks.scr import _patterns as pt
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import ScoreCategory, Severity
from malscope.core.modelkeys import SCRIPT


@check(
    id="SCR-006",
    slug="SCR.EXEC.LOLBIN",
    title="LOLBin / proxy execution from script",
    description=(
        "The script launches a living-off-the-land binary or interpreter (mshta, rundll32, "
        "regsvr32, certutil, cmd /c, WScript.Shell.Run, Start-Process, subprocess). Escalated "
        "when the argument holds a URL or an interpreter chain. CL 4.5."
    ),
    recommendation="Reconstruct the full command line and review the launched program's arguments.",
    applies_to=("script_real", "cmdline"),
    default_severity=Severity.MEDIUM,
    score_category=ScoreCategory.CAPABILITY,
    rule_ref="11.3/capability/download_cradle",
    dedup_key="lolbin_exec",
    suppresses=("STR-011",),
    attack=("T1218", "T1202"),
    models=(SCRIPT,),
    checklist_ref="4.5",
)
def scr_lolbin_exec(ctx: CheckContext) -> CheckOutcome:
    """Collect LOLBin call forms; escalate on URL or interpreter chain."""
    matches, raw = cm.scan_script(ctx, pt.LOLBIN_EXEC)
    evidence = []
    escalated = False
    for m in cm.dedupe(matches):
        esc = pt.LOLBIN_ESCALATE.search(cm.match_window(raw, m)) is not None
        escalated |= esc
        evidence.append(cm.match_evidence(ctx, m, raw, raises=esc))
    return cm.outcome(
        evidence,
        default=Severity.MEDIUM,
        severity=Severity.HIGH if escalated else None,
        reason="LOLBin argument contains a URL or an interpreter chain" if escalated else None,
        patterns_evaluated=len(pt.LOLBIN_EXEC),
    )
