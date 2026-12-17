"""STR-012: Hidden / encoded PowerShell invocation (catalog 8.2).

What: ``powershell|pwsh`` followed on the same line (<= 200 chars) by
``-e/-enc/-encodedcommand <base64>``, ``-w hidden``, ``-ep bypass`` /
``-executionpolicy bypass`` or ``-nop``. Lines with >= 2 such flags are counted
in ``metrics.multi_flag_lines`` (evidence values stay the raw match so PE-036
suppression matches). The ``-enc`` argument is decoded by the extractor
(UTF-16LE base64 -> ``ps1`` child), not here.

Why: this flag combination is rare in legitimate deployment and almost standard
in attack chains (CL 3.5, 4.5).

Severity: high. For script artifacts SCR-002/SCR-007 suppress it.

FP: low-medium (SCCM/Intune packages may use ``-ep bypass``).
"""

from __future__ import annotations

from malscope.checks.gen._base import finish
from malscope.checks.gen._text import hit_evidence, search_all, text_index
from malscope.checks.str import _patterns as sp
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import ScoreCategory, Severity
from malscope.core.modelkeys import TEXT


@check(
    id="STR-012",
    title="Hidden or encoded PowerShell invocation",
    description=(
        "PowerShell is started with encoded-command, hidden-window, bypass or no-profile "
        "flags, a combination typical for attack chains (CL 3.5, 4.5)."
    ),
    recommendation="Decode the -EncodedCommand argument (decoded child) and analyse it.",
    applies_to=("*",),
    default_severity=Severity.HIGH,
    score_category=ScoreCategory.CAPABILITY,
    rule_ref="11.3/capability/layered_obfuscation",
    attack=("T1059.001", "T1027.010"),
    models=(TEXT,),
    checklist_ref="3.5, 4.5",
)
def str_hidden_powershell(ctx: CheckContext) -> CheckOutcome:
    """Hit on PowerShell lines with hiding/encoding flags; mark multi-flag lines."""
    idx = text_index(ctx.model(TEXT))
    evidence = []
    multi = 0
    for h in search_all(idx, (sp.PS_HIDDEN,), ctx):
        line_end = idx.text.find("\n", h.pos)
        line = idx.text[h.pos : line_end if line_end >= 0 else h.pos + 8192][:8192]
        multi += len(sp.PS_FLAG.findall(line)) >= 2
        evidence.append(hit_evidence(idx, h, ctx))
    return finish(evidence, metrics={"multi_flag_lines": multi} if multi else None)
