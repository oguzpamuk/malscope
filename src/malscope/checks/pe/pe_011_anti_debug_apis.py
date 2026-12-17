"""PE-011: Anti-debug APIs (catalog 8.3).

What: counted APIs ``IsDebuggerPresent``, ``CheckRemoteDebuggerPresent``,
``NtQueryInformationProcess``, ``ZwQueryInformationProcess``,
``NtSetInformationThread``, ``OutputDebugString``. (``CloseHandle``/``NtClose``
and ``GetThreadContext`` alone are not counted.)

Why: a single API (especially ``IsDebuggerPresent``) is imported by the CRT;
several distinct ones point to deliberate anti-debugging (CL 6.5 AA-1).

Severity: low; medium with >= 3 distinct APIs.

FP: high for a single API (MSVC CRT), medium for several.
"""

from __future__ import annotations

from malscope.checks.gen._base import finish
from malscope.checks.pe._patterns import ANTI_DEBUG, import_evidence, import_map, present
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import ScoreCategory, Severity
from malscope.core.modelkeys import PE


@check(
    id="PE-011",
    title="Anti-debugging APIs",
    description="Debugger-detection APIs are imported (CL 6.5 AA-1).",
    recommendation="Expect debugger checks during dynamic analysis.",
    applies_to=("pe_exe", "pe_dll"),
    default_severity=Severity.LOW,
    score_category=ScoreCategory.CAPABILITY,
    rule_ref="11.3/capability/anti_analysis",
    dedup_key="anti_analysis",
    attack=("T1622",),
    models=(PE,),
    checklist_ref="6.5 AA-1",
    params={"min_distinct": 3},
)
def pe_anti_debug_apis(ctx: CheckContext) -> CheckOutcome:
    """Hit on counted anti-debug APIs; escalate on several."""
    pe = ctx.model(PE)
    imports = import_map(pe)
    used = present(imports, ANTI_DEBUG)
    escalate = len(used) >= ctx.param("min_distinct", 3)
    return finish(
        import_evidence(imports, used, raises=escalate),
        severity=Severity.MEDIUM if escalate else None,
        reason=f"{len(used)} distinct anti-debug APIs" if escalate else None,
    )
