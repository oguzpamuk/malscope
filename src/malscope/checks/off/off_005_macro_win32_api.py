"""OFF-005: Win32 API declarations in a macro - shellcode runner (catalog 8.7).

What/why: ``Declare [PtrSafe] Function|Sub X Lib "kernel32|ntdll|user32|
advapi32" [Alias "Y"]`` (alias name used when present). Allocating memory,
copying code and starting a thread from a macro is a known shellcode runner
pattern without legitimate equivalent.

Severity: medium; critical when VirtualAlloc(Ex) + (RtlMoveMemory or
WriteProcessMemory) + (CreateThread, CreateRemoteThread or a callback API such
as EnumSystemLocalesA) are all declared.

FP: low (a single Declare in a legitimate macro stays medium).
"""

from __future__ import annotations

from malscope.checks.off import _common as oc
from malscope.checks.off import _patterns as pt
from malscope.checks.scr import _common as cm
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import ScoreCategory, Severity


@check(
    id="OFF-005",
    slug="OFF.VBA.WIN32_API",
    title="Macro declares Win32 APIs (shellcode runner)",
    description=(
        "The VBA code declares native Win32 APIs. Critical when memory allocation, memory "
        "copy and thread/callback execution APIs are all declared (shellcode runner). CL 4.6 B."
    ),
    recommendation="Extract the byte array used with the APIs and analyse it as shellcode.",
    applies_to=("office", "vba_source"),
    default_severity=Severity.MEDIUM,
    score_category=ScoreCategory.CAPABILITY,
    rule_ref="11.3/capability/injection_shellcode",
    dedup_key="injection",
    attack=("T1106", "T1055"),
    checklist_ref="4.6 B",
)
def off_macro_win32_api(ctx: CheckContext) -> CheckOutcome:
    """Collect declared APIs; the alloc+copy+exec triad is critical."""
    hits = oc.vba_find(ctx, {"OFF_DECLARE": pt.DECLARE})
    apis: set[str] = set()
    for _, m in hits:
        d = pt.DECLARE.match(m.value)
        if d:
            apis.add((d.group("alias") or d.group("name")).lower())
    triad = bool(apis & pt.API_ALLOC and apis & pt.API_COPY and apis & pt.API_EXEC)
    evidence = [oc.vba_evidence(s, m, raises=triad) for s, m in hits]
    if evidence:
        evidence.append(cm.metric_evidence("apis=" + ",".join(sorted(apis)), raises=triad))
    return cm.outcome(
        evidence,
        default=Severity.MEDIUM,
        severity=Severity.CRITICAL if triad else None,
        reason=(
            "VirtualAlloc + memory copy + thread/callback APIs declared together" if triad else None
        ),
        patterns_evaluated=1,
    )
