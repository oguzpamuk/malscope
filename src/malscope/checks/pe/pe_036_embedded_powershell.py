"""PE-036: Binary carrying encoded PowerShell / commands (catalog 8.3).

What: in the PE strings (ASCII + UTF-16LE text view) a download-and-execute
cradle (``IEX (New-Object Net.WebClient).DownloadString(``, ``iwr ... | iex``,
``.DownloadString('http...')``) or the STR-012 hidden/encoded PowerShell
pattern. Evidence: string + offset. This is the PE-specific, higher-confidence
form of STR-011/STR-012 (a full ``powershell -enc`` command inside an EXE);
STR-012 patterns are reused verbatim and LOLBin (STR-011) matches inside the
same strings are added with identical values so suppression applies.

Why: a compiled binary carrying a full download cradle indicates a
stager/dropper (CL 3.5).

Severity: high.

FP: low-medium (management tools).

Suppresses: STR-011, STR-012 (same string).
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
    id="PE-036",
    title="Binary embeds an encoded PowerShell command or download cradle",
    description=(
        "A complete PowerShell download cradle or hidden/encoded PowerShell command line "
        "is stored inside a compiled binary, a stager/dropper indicator (CL 3.5)."
    ),
    recommendation="Decode the command and analyse the remote payload it references.",
    applies_to=("pe_group",),
    default_severity=Severity.HIGH,
    score_category=ScoreCategory.CAPABILITY,
    rule_ref="11.3/capability/download_cradle",
    dedup_key="download_exec",
    suppresses=("STR-011", "STR-012"),
    attack=("T1059.001", "T1105"),
    models=(TEXT,),
    checklist_ref="3.5",
)
def pe_embedded_powershell(ctx: CheckContext) -> CheckOutcome:
    """Hit on cradles or hidden PowerShell; align overlapping STR-011 evidence."""
    idx = text_index(ctx.model(TEXT))
    own = list(search_all(idx, (*sp.PS_CRADLE, sp.PS_HIDDEN), ctx))
    if not own:
        return CheckOutcome.passed()
    evidence = [hit_evidence(idx, h, ctx) for h in own]
    spans = [(h.pos - 512, h.end + 512) for h in own]
    for h in search_all(idx, sp.LOLBIN, ctx):
        if any(a <= h.pos < b for a, b in spans):
            evidence.append(hit_evidence(idx, h, ctx))
    return finish(evidence)
