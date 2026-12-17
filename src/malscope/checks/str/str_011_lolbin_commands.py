r"""STR-011: LOLBin and proxy-execution command strings (catalog 8.2).

What: command-shaped LOLBin invocations (not bare program names): ``mshta
http:/vbscript:/javascript:``, ``rundll32 x,Entry``, ``regsvr32 ... /i:http``,
``certutil ... -urlcache/-decode``, ``bitsadmin /transfer``, ``msiexec ... /i
... http://``, ``cmd /c|/k``, ``wmic ... process call create``, ``conhost
--headless``, ``forfiles ... /c``, ``installutil``, ``msbuild x.xml/csproj``,
``cmstp /s``, ``odbcconf ... /a {regsvr``. All gaps are bounded
(``[^\r\n]{0,200}``).

Why: a LOLBin command line in a binary or document points to proxy execution
(PRD FR-26: "LOLBin string -> medium").

Severity: medium. Script, ``cmdline`` and ``vba_source`` artifacts are covered
by SCR/OFF checks, which suppress this finding on equal evidence.

FP: medium (admin tools, installers).
"""

from __future__ import annotations

from malscope.checks.gen._base import finish
from malscope.checks.str import _patterns as sp
from malscope.checks.str._common import pattern_evidence
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import ScoreCategory, Severity
from malscope.core.modelkeys import TEXT


@check(
    id="STR-011",
    title="LOLBin proxy-execution command line",
    description=(
        "A command line invoking a living-off-the-land binary in an execution-capable form "
        "was found (CL 3.5, 4.5)."
    ),
    recommendation="Reconstruct the full command and its target; check for download URLs.",
    applies_to=("*",),
    default_severity=Severity.MEDIUM,
    score_category=ScoreCategory.CAPABILITY,
    rule_ref="11.3/capability/download_cradle",
    dedup_key="lolbin_exec",
    attack=("T1218",),
    models=(TEXT,),
    checklist_ref="3.5, 4.5",
)
def str_lolbin_commands(ctx: CheckContext) -> CheckOutcome:
    """Hit on any command-shaped LOLBin pattern."""
    _, evidence, _ = pattern_evidence(ctx, sp.LOLBIN)
    return finish(evidence, metrics={"patterns_evaluated": len(sp.LOLBIN)})
