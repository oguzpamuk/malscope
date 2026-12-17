"""OFF-003: Command execution from a macro (catalog 8.7).

What/why: ``Shell(``, ``WScript.Shell``, ``.Run``, ``.Exec``,
``ShellExecute``, ``Shell.Application``, ``Win32_Process ... Create``,
``MMC20.Application``, ``MacScript``, ``AppleScriptTask`` - the macro can run
OS commands.

Severity: high.

FP: low-medium.
"""

from __future__ import annotations

from malscope.checks.off import _common as oc
from malscope.checks.off import _patterns as pt
from malscope.checks.scr import _common as cm
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import ScoreCategory, Severity


@check(
    id="OFF-003",
    slug="OFF.VBA.COMMAND_EXEC",
    title="Macro executes OS commands",
    description=(
        "The VBA code can run operating system commands (Shell, WScript.Shell.Run/Exec, "
        "ShellExecute, WMI Win32_Process.Create, MMC20, MacScript). CL 4.6 B."
    ),
    recommendation="Reconstruct the executed command; check for a download in the same project.",
    applies_to=("office", "vba_source"),
    default_severity=Severity.HIGH,
    score_category=ScoreCategory.CAPABILITY,
    rule_ref="11.3/capability/download_cradle",
    dedup_key="lolbin_exec",
    suppresses=("STR-011",),
    attack=("T1059.005", "T1059.003"),
    checklist_ref="4.6 B",
)
def off_macro_command_exec(ctx: CheckContext) -> CheckOutcome:
    """Collect command-execution tokens."""
    evidence = [oc.vba_evidence(s, m) for s, m in oc.vba_find(ctx, pt.CMD_EXEC)]
    return cm.outcome(evidence, default=Severity.HIGH, patterns_evaluated=len(pt.CMD_EXEC))
