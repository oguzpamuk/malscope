"""NET-004: Dangerous native API via P/Invoke (catalog 8.4).

What: ``ImplMap`` (DllImport) module + function names (``DotnetModel.pinvoke``)
are normalised like PE imports and compared with the PE-009/010/012/017 API
sets. Evidence: ``kernel32!VirtualAllocEx`` etc.

Why: P/Invoke is the only route to native injection from .NET (CL 4.2).

Severity: medium; high when one PE-010 injection pattern is fully satisfied
through P/Invoke.

FP: medium.
"""

from __future__ import annotations

from malscope.checks.gen._base import ev, finish
from malscope.checks.pe import _patterns as pp
from malscope.checks.pe.pe_010_injection_apis import matched_patterns
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import EvidenceForm, EvidenceKind, ScoreCategory, Severity
from malscope.core.modelkeys import DOTNET
from malscope.core.parsed import PeImport

DANGEROUS = (
    pp.LOADER_ALLOC
    | pp.LOADER_PROTECT
    | pp.LOADER_EXEC
    | pp.CALLBACK_ABUSE
    | frozenset().union(*(g for groups in pp.INJECTION_PATTERNS.values() for g in groups))
    | pp.KEYBOARD_HOOK
    | pp.KEY_STATE
    | pp.DEFENSE_PATCH
    | pp.UNHOOK_MAP
    | pp.api_set(
        "GetClipboardData", "BitBlt", "UpdateProcThreadAttribute", "SetProcessMitigationPolicy"
    )
)


@check(
    id="NET-004",
    title="Dangerous native API imported via P/Invoke",
    description=(
        "DllImport declarations reference injection, loader, collection or evasion "
        "native APIs (CL 4.2)."
    ),
    recommendation="Review the managed code calling these P/Invoke stubs.",
    applies_to=("dotnet",),
    default_severity=Severity.MEDIUM,
    score_category=ScoreCategory.CAPABILITY,
    rule_ref="11.3/capability/injection_shellcode",
    dedup_key="injection",
    attack=("T1106", "T1055"),
    models=(DOTNET,),
    checklist_ref="4.2",
)
def net_pinvoke_native_api(ctx: CheckContext) -> CheckOutcome:
    """Hit on dangerous P/Invoke targets; escalate on a full injection pattern."""
    model = ctx.model(DOTNET)
    imports: dict[str, PeImport] = {}
    for dll, fn in model.pinvoke:
        imports.setdefault(
            pp.norm_api(fn), PeImport(dll=dll, name=fn, name_norm=pp.norm_api(fn), ordinal=None)
        )
    hits = {n: i for n, i in imports.items() if n in DANGEROUS}
    patterns = matched_patterns(imports)
    evidence = [
        ev(
            EvidenceForm.IMPORT,
            f"{i.dll.lower()}!{i.name} (P/Invoke)",
            kind=EvidenceKind.INFERRED,
            raises=any(n in names for names in patterns.values()),
        )
        for n, i in sorted(hits.items())
    ]
    evidence += [
        ev(EvidenceForm.PATTERN, f"injection pattern via P/Invoke: {p}", raises=True)
        for p in patterns
    ]
    return finish(
        evidence,
        severity=Severity.HIGH if patterns else None,
        reason="complete process-injection pattern via P/Invoke" if patterns else None,
    )
