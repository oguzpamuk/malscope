"""SCR-022: Shell script system modification and trace removal (catalog 8.12).

What/why: ``history -c``, ``unset HISTFILE``, ``HISTFILE=/dev/null``,
``chattr +i``, setuid ``chmod``, appending to ``authorized_keys``, killing
competing miners, ``iptables -F``, ``setenforce 0``,
``/proc/sys/kernel/{nmi_watchdog,randomize_va_space}`` - shared steps of
Linux botnet and miner scripts. At least 2 distinct indicators are required.

Severity: medium.

FP: medium - system administration scripts.
"""

from __future__ import annotations

from malscope.checks.scr import _common as cm
from malscope.checks.scr import _patterns as pt
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import ScoreCategory, Severity
from malscope.core.modelkeys import SCRIPT


@check(
    id="SCR-022",
    slug="SCR.SHELL.SYSTEM_TAMPER",
    title="Shell script system modification and trace removal",
    description=(
        "The shell script clears history, makes files immutable, sets setuid bits, plants SSH "
        "keys, kills competing miners, flushes firewall rules or disables SELinux/ASLR "
        "(at least two distinct indicators). CL 4.5 (Shell)."
    ),
    recommendation="Check affected hosts for planted keys, immutable files and disabled controls.",
    applies_to=("sh", "cmdline"),
    default_severity=Severity.MEDIUM,
    score_category=ScoreCategory.CAPABILITY,
    attack=("T1070.003", "T1222.002", "T1098.004"),
    models=(SCRIPT,),
    checklist_ref="4.5 (Shell)",
    params={"min_indicators": 2},
)
def scr_shell_tamper(ctx: CheckContext) -> CheckOutcome:
    """Hit when >= ``min_indicators`` distinct indicators are present."""
    matches, raw = cm.scan_script(ctx, pt.SHELL_TAMPER)
    kinds = {m.pattern_id for m in matches}
    if len(kinds) < ctx.param("min_indicators", 2):
        return CheckOutcome.passed(patterns_evaluated=len(pt.SHELL_TAMPER))
    evidence = [cm.match_evidence(ctx, m, raw) for m in cm.dedupe(matches)]
    return cm.outcome(evidence, default=Severity.MEDIUM, patterns_evaluated=len(pt.SHELL_TAMPER))
