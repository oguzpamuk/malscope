"""STR-014: Event log clearing (catalog 8.2).

What: ``wevtutil cl|clear-log``, ``Clear-EventLog``, ``Remove-EventLog``,
``fsutil usn deletejournal``, ``auditpol /clear``.

Why: trace removal (defense evasion, CL 3.5).

Severity: medium.

FP: low-medium (administration scripts).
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
    id="STR-014",
    title="Event log clearing command",
    description=(
        "Commands that clear Windows event logs, the USN journal or audit policy "
        "indicate anti-forensic intent (CL 3.5)."
    ),
    recommendation="Check log integrity on affected hosts; look for other defense-evasion steps.",
    applies_to=("*",),
    default_severity=Severity.MEDIUM,
    score_category=ScoreCategory.CAPABILITY,
    attack=("T1070.001",),
    models=(TEXT,),
    checklist_ref="3.5",
)
def str_eventlog_clearing(ctx: CheckContext) -> CheckOutcome:
    """Hit on any pattern of the check's list."""
    _, evidence, _ = pattern_evidence(ctx, sp.EVENTLOG)
    return finish(evidence, metrics={"patterns_evaluated": len(sp.EVENTLOG)})
