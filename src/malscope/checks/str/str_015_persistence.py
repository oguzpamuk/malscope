r"""STR-015: Persistence locations and commands (catalog 8.2).

What: ``\CurrentVersion\Run|RunOnce|RunServices|Policies\Explorer\Run``,
``\Winlogon\Shell|Userinit``, ``\Image File Execution Options\``, the
Startup folder, ``schtasks /create``, ``sc create``, ``New-Service``,
``Register-ScheduledTask``, ``__EventFilter``, ``CommandLineEventConsumer``,
``\InprocServer32``; Linux/macOS ``/etc/cron``, ``crontab -``,
``/etc/systemd/system/``, ``~/Library/LaunchAgents``, ``/Library/LaunchDaemons``.

Why: persistence capability (CL 3.5, 6.9 CP-2); also common in installers,
hence medium.

Severity: medium. SCR-012 (scripts) and ELF-005 suppress it on equal evidence.

FP: medium (installers, updaters).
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
    id="STR-015",
    title="Persistence location or command",
    description=(
        "Autorun registry keys, startup folders, scheduled tasks, services, WMI "
        "subscriptions or Unix cron/systemd/launchd locations indicate a persistence "
        "capability (CL 3.5, 6.9 CP-2)."
    ),
    recommendation="Identify the persisted command and its target; check installers separately.",
    applies_to=("*",),
    default_severity=Severity.MEDIUM,
    score_category=ScoreCategory.CAPABILITY,
    rule_ref="11.3/capability/persistence",
    dedup_key="persistence",
    attack=("T1547.001", "T1053.005", "T1543.003"),
    models=(TEXT,),
    checklist_ref="3.5, 6.9 CP-2",
)
def str_persistence(ctx: CheckContext) -> CheckOutcome:
    """Hit on any pattern of the check's list."""
    _, evidence, _ = pattern_evidence(ctx, sp.PERSIST)
    return finish(evidence, metrics={"patterns_evaluated": len(sp.PERSIST)})
