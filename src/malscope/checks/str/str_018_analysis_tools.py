"""STR-018: Analysis tool name list (catalog 8.2).

What: ``x64dbg``, ``x32dbg``, ``ollydbg``, ``windbg``, ``ida(64|q|w).exe``,
``ghidra``, ``wireshark``, ``procmon``, ``procexp``, ``processhacker``,
``fiddler``, ``tcpview``, ``autoruns``, ``pestudio``, ``dnspy``,
``httpdebugger``, ``immunitydebugger``, ``regshot``. Only names with ``.exe``
or names occurring as a list (>= 3 names within 512 characters) count.

Why: ability to detect an analysis environment and change behaviour
(CL 6.5 AA-4).

Severity: low; medium with >= 4 distinct tool names (``min_distinct``).

FP: medium (system administration tools, the tools themselves).
"""

from __future__ import annotations

from malscope.checks.gen._base import finish
from malscope.checks.gen._text import Hit, hit_evidence, search_all, text_index
from malscope.checks.str import _patterns as sp
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import ScoreCategory, Severity
from malscope.core.modelkeys import TEXT


def _tool(h: Hit) -> str:
    return h.value.lower().removesuffix(".exe")


def counted_hits(hits: list[Hit], window: int = 512, min_list: int = 3) -> list[Hit]:
    """Keep ``.exe`` hits and hits inside a 512-char window with >= 3 distinct names."""
    keep: dict[int, Hit] = {h.pos: h for h in hits if h.value.lower().endswith(".exe")}
    lo = 0
    for hi in range(len(hits)):
        while hits[hi].pos - hits[lo].pos > window:
            lo += 1
        group = hits[lo : hi + 1]
        if len({_tool(h) for h in group}) >= min_list:
            keep.update({h.pos: h for h in group})
    return [keep[k] for k in sorted(keep)]


@check(
    id="STR-018",
    title="List of analysis tool names",
    description=(
        "Debugger, monitor and reverse-engineering tool names (as executables or as a "
        "list) indicate checks for an analysis environment (CL 6.5 AA-4)."
    ),
    recommendation="Expect anti-analysis behaviour; use hardened analysis environments.",
    applies_to=("*",),
    default_severity=Severity.LOW,
    score_category=ScoreCategory.CAPABILITY,
    dedup_key="anti_analysis",
    attack=("T1518.001", "T1497.001"),
    models=(TEXT,),
    checklist_ref="6.5 AA-4",
    params={"min_distinct": 4},
)
def str_analysis_tools(ctx: CheckContext) -> CheckOutcome:
    """Hit on counted tool names; escalate on many distinct tools."""
    idx = text_index(ctx.model(TEXT))
    hits = counted_hits(list(search_all(idx, (sp.ANALYSIS_TOOLS,), ctx)))
    distinct = {_tool(h) for h in hits}
    escalate = len(distinct) >= ctx.param("min_distinct", 4)
    return finish(
        (hit_evidence(idx, h, ctx, raises=escalate) for h in hits),
        severity=Severity.MEDIUM if escalate else None,
        reason=f"{len(distinct)} distinct analysis tool names" if escalate else None,
    )
