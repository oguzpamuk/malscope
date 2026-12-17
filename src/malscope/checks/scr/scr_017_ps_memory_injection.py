"""SCR-017: PowerShell suspicious .NET/COM memory and process use (catalog 8.12).

What/why: Win32 API names (PE-009/010 sets: ``VirtualAlloc``,
``WriteProcessMemory``, ``CreateThread`` ...) used together with ``Marshal``
copying or ``GetDelegateForFunctionPointer``, or a ``[Byte[]]`` literal of
>= 100 ``0x..`` bytes (shellcode array).

Severity: medium; high when ``VirtualAlloc`` + ``Marshal.Copy`` +
(``CreateThread`` or ``GetDelegateForFunctionPointer``) are all present.

FP: low.
"""

from __future__ import annotations

from malscope.checks.scr import _common as cm
from malscope.checks.scr import _patterns as pt
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import ScoreCategory, Severity
from malscope.core.modelkeys import SCRIPT

_APIS = frozenset(
    {"SCR_PSM_VALLOC", "SCR_PSM_WPM", "SCR_PSM_CRT", "SCR_PSM_RTLMOVE", "SCR_PSM_OPENPROCESS"}
)
_MARSHAL = frozenset({"SCR_PSM_MARSHAL_COPY", "SCR_PSM_DELEGATE"})


@check(
    id="SCR-017",
    slug="SCR.POWERSHELL.MEMORY_INJECTION",
    title="PowerShell in-memory shellcode / injection pattern",
    description=(
        "The PowerShell text combines Win32 memory/thread APIs with Marshal copying or "
        "delegate creation, or embeds a large byte-array literal. Escalated when "
        "VirtualAlloc, Marshal.Copy and CreateThread/GetDelegateForFunctionPointer all appear. CL "
        "4.5."
    ),
    recommendation="Extract the byte array statically and analyse it as shellcode; escalate.",
    applies_to=("ps1",),
    default_severity=Severity.MEDIUM,
    score_category=ScoreCategory.CAPABILITY,
    rule_ref="11.3/capability/injection_shellcode",
    dedup_key="injection",
    attack=("T1055", "T1620"),
    models=(SCRIPT,),
    checklist_ref="4.5",
)
def scr_ps_memory_injection(ctx: CheckContext) -> CheckOutcome:
    """API + Marshal combination or shellcode array; triad escalates."""
    matches, raw = cm.scan_script(ctx, pt.PS_MEMORY)
    ids = {m.pattern_id for m in matches}
    arr = pt.PS_SHELLCODE_ARRAY.search(cm.bounded(raw))
    if arr:
        matches.append(cm.Match("SCR_PSM_BYTE_ARRAY", arr.group(0)[:120] + "...", arr.start()))
    if not ((ids & _APIS and ids & _MARSHAL) or arr):
        return CheckOutcome.passed(patterns_evaluated=len(pt.PS_MEMORY) + 1)
    triad = {"SCR_PSM_VALLOC", "SCR_PSM_MARSHAL_COPY"} <= ids and bool(
        ids & {"SCR_PSM_CRT", "SCR_PSM_DELEGATE"}
    )
    evidence = [cm.match_evidence(ctx, m, raw, raises=triad) for m in cm.dedupe(matches)]
    return cm.outcome(
        evidence,
        default=Severity.MEDIUM,
        severity=Severity.HIGH if triad else None,
        reason="VirtualAlloc + Marshal.Copy + thread/delegate execution" if triad else None,
        patterns_evaluated=len(pt.PS_MEMORY) + 1,
    )
