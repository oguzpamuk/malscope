"""PE-009: Shellcode loader API set (catalog 8.3).

What: memory allocation (``VirtualAlloc``, ``NtAllocateVirtualMemory``,
``HeapCreate``) **and** protection change or copy (``VirtualProtect``,
``NtProtectVirtualMemory``, ``RtlMoveMemory``, ``RtlCopyMemory``) **and**
execution (``CreateThread``, ``NtCreateThreadEx``, ``RtlCreateUserThread``)
imported together (normal + delay-load; ``A/W/Ex`` normalised).

Why: the classic in-memory payload execution pattern (CL 4.1, 14.2).

Severity: medium; high when a callback-abuse API is also imported
(``EnumSystemLocalesA``, ``EnumWindows``, ``EnumChildWindows``,
``CreateThreadpoolWait``, ``CertEnumSystemStore``, ``EnumDisplayMonitors``,
``EnumFontFamiliesEx``, ``CreateTimerQueueTimer``).

FP: medium (JIT engines, games, browsers). Suppressed by PE-010 on equal
import evidence.
"""

from __future__ import annotations

from malscope.checks.gen._base import finish
from malscope.checks.pe._patterns import (
    CALLBACK_ABUSE,
    LOADER_ALLOC,
    LOADER_EXEC,
    LOADER_PROTECT,
    import_evidence,
    import_map,
    present,
)
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import ScoreCategory, Severity
from malscope.core.modelkeys import PE


@check(
    id="PE-009",
    title="Shellcode loader API combination",
    description=(
        "Allocation, protection-change/copy and thread-execution APIs are imported "
        "together, the classic in-memory payload loader pattern (CL 4.1, 14.2)."
    ),
    recommendation="Locate the buffer passed to the thread API; look for embedded shellcode.",
    applies_to=("pe_exe", "pe_dll"),
    default_severity=Severity.MEDIUM,
    score_category=ScoreCategory.CAPABILITY,
    rule_ref="11.3/capability/injection_shellcode",
    dedup_key="injection",
    attack=("T1620", "T1106"),
    models=(PE,),
    checklist_ref="4.1, 14.2",
)
def pe_shellcode_loader_apis(ctx: CheckContext) -> CheckOutcome:
    """Hit when all three groups are imported; escalate on callback abuse."""
    pe = ctx.model(PE)
    imports = import_map(pe)
    groups = [present(imports, g) for g in (LOADER_ALLOC, LOADER_PROTECT, LOADER_EXEC)]
    if pe.is_dotnet or not all(groups):
        return CheckOutcome.passed()
    callbacks = present(imports, CALLBACK_ABUSE)
    evidence = import_evidence(imports, set().union(*groups))
    evidence += import_evidence(imports, callbacks, raises=True)
    return finish(
        evidence,
        severity=Severity.HIGH if callbacks else None,
        reason="callback-abuse API imported as execution primitive" if callbacks else None,
    )
