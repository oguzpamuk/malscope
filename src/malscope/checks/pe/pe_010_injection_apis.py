"""PE-010: Process injection API set (catalog 8.3).

What: one complete pattern among (a) classic: ``OpenProcess`` +
``VirtualAllocEx``/``NtAllocateVirtualMemory`` + ``WriteProcessMemory``/
``NtWriteVirtualMemory`` + ``CreateRemoteThread``/``NtCreateThreadEx``/
``RtlCreateUserThread``; (b) APC: ``OpenThread``/``CreateProcess`` +
``QueueUserAPC``/``NtQueueApcThread`` + ``WriteProcessMemory``; (c) hollowing:
``CreateProcess`` + ``Nt/ZwUnmapViewOfSection`` + ``SetThreadContext`` +
``ResumeThread``; (d) section mapping: ``NtCreateSection`` +
``NtMapViewOfSection``. Evidence: pattern name and APIs. Note: catalog
normalisation strips ``Ex`` so ``VirtualAllocEx`` and ``VirtualAlloc`` are the
same normalised name.

Why: writing to and executing in another process' memory; rare in end-user
software (CL 6.9 CP-1, 14.2, PRD FR-27).

Severity: high.

FP: low-medium (debuggers, security products, anti-cheat).

Suppresses: PE-009 (same API evidence).
"""

from __future__ import annotations

from malscope.checks.gen._base import ev, finish
from malscope.checks.pe._patterns import INJECTION_PATTERNS, import_evidence, import_map, present
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import EvidenceForm, EvidenceKind, ScoreCategory, Severity
from malscope.core.modelkeys import PE
from malscope.core.parsed import PeImport


def matched_patterns(imports: dict[str, PeImport]) -> dict[str, set[str]]:
    """Return ``pattern name -> matched names`` for complete injection patterns."""
    out: dict[str, set[str]] = {}
    for name, groups in INJECTION_PATTERNS.items():
        hits = [present(imports, g) for g in groups]
        if all(hits):
            out[name] = set().union(*hits)
    return out


@check(
    id="PE-010",
    title="Process injection API combination",
    description=(
        "A complete process-injection API pattern (remote thread, APC, hollowing or "
        "section mapping) is imported (CL 6.9 CP-1, 14.2)."
    ),
    recommendation="Escalate to reverse engineering; identify the target process and payload.",
    applies_to=("pe_exe", "pe_dll"),
    default_severity=Severity.HIGH,
    score_category=ScoreCategory.CAPABILITY,
    rule_ref="11.3/capability/injection_shellcode",
    dedup_key="injection",
    suppresses=("PE-009",),
    attack=("T1055",),
    models=(PE,),
    checklist_ref="6.9 CP-1, 14.2",
)
def pe_injection_apis(ctx: CheckContext) -> CheckOutcome:
    """Hit on any complete injection pattern."""
    pe = ctx.model(PE)
    if pe.is_dotnet:
        return CheckOutcome.passed()
    imports = import_map(pe)
    evidence = []
    for name, names in matched_patterns(imports).items():
        evidence.append(
            ev(EvidenceForm.PATTERN, f"injection pattern: {name}", kind=EvidenceKind.INFERRED)
        )
        evidence += import_evidence(imports, names)
    return finish(evidence)
