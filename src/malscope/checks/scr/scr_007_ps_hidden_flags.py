"""SCR-007: PowerShell launched with hiding / bypass flags (catalog 8.12).

What/why: inside a ``powershell``/``pwsh`` invocation (same line, <= 2000
chars): ``-w hidden``, ``-ep bypass``, ``-ExecutionPolicy Bypass``, ``-nop``,
``-noni``, ``-sta``, ``-c "& {``. Abbreviated parameter forms are matched
(PowerShell prefix matching). Not applied to ``ps1`` files themselves.

Severity: medium; high when >= 2 distinct flags appear in one invocation.

FP: medium - admin scripts often use ``-nop -ep bypass`` (single flag stays medium).
"""

from __future__ import annotations

from malscope.checks.scr import _common as cm
from malscope.checks.scr import _patterns as pt
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import ScoreCategory, Severity
from malscope.core.modelkeys import SCRIPT
from malscope.core.models import Evidence


@check(
    id="SCR-007",
    slug="SCR.POWERSHELL.HIDDEN_FLAGS",
    title="PowerShell started with hiding/bypass flags",
    description=(
        "A PowerShell invocation uses hiding or policy-bypass flags (-w hidden, -ep bypass, "
        "-nop, -noni, -sta, -c &{). Escalated when two or more flags are combined. CL 4.5."
    ),
    recommendation="Review the full PowerShell command line and the launching context.",
    applies_to=("script_real", "!ps1", "cmdline"),
    default_severity=Severity.MEDIUM,
    score_category=ScoreCategory.CAPABILITY,
    dedup_key="obfuscation",
    suppresses=("STR-012",),
    attack=("T1059.001", "T1564.003"),
    models=(SCRIPT,),
    checklist_ref="4.5",
)
def scr_ps_hidden_flags(ctx: CheckContext) -> CheckOutcome:
    """Count distinct flags per invocation; >= 2 escalates."""
    raw, norm = cm.script_texts(ctx)
    evidence: list[Evidence] = []
    max_flags = 0
    for text, normalized_only in ((raw, False), (norm, True)):
        for launch in pt.PS_LAUNCH.finditer(cm.bounded(text)):
            ctx.budget.check()
            seg = launch.group(0)
            found = {pid: p.search(seg) for pid, p in pt.PS_FLAGS.items()}
            hits = {pid: m for pid, m in found.items() if m}
            if not hits:
                continue
            max_flags = max(max_flags, len(hits))
            for pid in sorted(hits):
                off = None if normalized_only else launch.start() + hits[pid].start()
                evidence.append(
                    cm.match_evidence(
                        ctx,
                        cm.Match(pid, hits[pid].group(0).strip(), off, normalized_only),
                        raw,
                        raises=len(hits) >= 2,
                    )
                )
        if evidence:
            break
    esc = max_flags >= 2
    return cm.outcome(
        evidence,
        default=Severity.MEDIUM,
        severity=Severity.HIGH if esc else None,
        reason=f"{max_flags} hiding/bypass flags combined in one invocation" if esc else None,
        patterns_evaluated=len(pt.PS_FLAGS),
    )
