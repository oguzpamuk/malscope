"""STR-026: Known attack / hacktool names (catalog 8.2).

What: ``mimikatz``, ``rubeus``, ``seatbelt``, ``sharphound``, ``bloodhound``,
``lazagne``, ``kekeo``, ``safetykatz``, ``nanodump``, ``pypykatz``,
``impacket``, ``crackmapexec``, ``netexec``, ``responder``, ``chisel``,
``ligolo``; ``rclone copy|sync`` and ``megacmd``/``mega-put`` only in command
form. Classes: credential, discovery, tunneling, exfil.

Why: post-exploitation and exfiltration tools; also PUA/hacktool class
(CL 4.13, 6.9, 11.1).

Severity: medium; high with >= 2 distinct tools or a tool pair (``mimikatz`` +
``sekurlsa``).

FP: medium (security team files, training content).
"""

from __future__ import annotations

from malscope.checks.gen._base import finish
from malscope.checks.gen._text import hit_evidence, search_all, text_index
from malscope.checks.str import _patterns as sp
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import ScoreCategory, Severity
from malscope.core.modelkeys import TEXT


def tool_name(value: str) -> str:
    """Normalise a matched tool string to its tool name."""
    return value.lower().split()[0].replace("-", "")


@check(
    id="STR-026",
    title="Known attack or hacktool names",
    description=(
        "Names of credential-theft, discovery, tunnelling or exfiltration tools commonly "
        "used after compromise were found (CL 4.13, 6.9)."
    ),
    recommendation="Determine whether the file belongs to an authorised security activity.",
    applies_to=("*",),
    default_severity=Severity.MEDIUM,
    score_category=ScoreCategory.CAPABILITY,
    attack=("T1588.002",),
    models=(TEXT,),
    checklist_ref="4.13, 6.9",
    params={"min_distinct": 2},
)
def str_hacktools(ctx: CheckContext) -> CheckOutcome:
    """Hit on tool names; escalate on several tools or mimikatz + sekurlsa."""
    idx = text_index(ctx.model(TEXT))
    hits = list(search_all(idx, (sp.HACKTOOLS,), ctx))
    tools = {tool_name(h.value) for h in hits}
    pair = "mimikatz" in tools and "sekurlsa::" in idx.text.lower()
    escalate = bool(hits) and (len(tools) >= ctx.param("min_distinct", 2) or pair)
    return finish(
        (hit_evidence(idx, h, ctx, raises=escalate) for h in hits),
        severity=Severity.HIGH if escalate else None,
        reason=(
            "several distinct hacktools or a tool pair (mimikatz + sekurlsa)" if escalate else None
        ),
    )
