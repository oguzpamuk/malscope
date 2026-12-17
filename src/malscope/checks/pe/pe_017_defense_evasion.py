r"""PE-017: Defense evasion - AMSI / ETW / mitigation policy / PPID spoofing (catalog 8.3).

What: at least one complete pattern: (a) ``AmsiScanBuffer``/``AmsiOpenSession``/
``amsi.dll`` string + ``VirtualProtect``/``WriteProcessMemory`` import;
(b) ``EtwEventWrite``/``NtTraceEvent`` string + ``VirtualProtect``;
(c) ``UpdateProcThreadAttribute`` + (``PROC_THREAD_ATTRIBUTE_PARENT_PROCESS``
string or ``InitializeProcThreadAttributeList`` import) - the raw constant
``0x00020000`` cannot be located without disassembly;
(d) ``SetProcessMitigationPolicy``; (e) ``\KnownDlls\ntdll.dll`` or
``C:\Windows\System32\ntdll.dll`` string + ``NtMapViewOfSection``/
``MapViewOfFile`` (unhooking).

Why: impairing EDR/AV visibility; very rare in legitimate applications
(CL 6.5 AA-9, 14.2).

Severity: high.

FP: low (security products, profilers).
"""

from __future__ import annotations

from malscope.checks.gen._base import ev, finish
from malscope.checks.gen._text import TextIndex
from malscope.checks.pe._patterns import (
    AMSI_RE,
    DEFENSE_PATCH,
    ETW_RE,
    NTDLL_PATH_RE,
    PPID_RE,
    UNHOOK_MAP,
    api_set,
    import_evidence,
    import_map,
    present,
)
from malscope.checks.pe._text import string_hits, strings_index
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import EvidenceForm, EvidenceKind, ScoreCategory, Severity
from malscope.core.modelkeys import PE
from malscope.core.models import Evidence
from malscope.core.parsed import PeImport


def _patterns(
    ctx: CheckContext, imports: dict[str, PeImport], idx: TextIndex | None
) -> list[tuple[str, set[str], list[Evidence]]]:
    out: list[tuple[str, set[str], list[Evidence]]] = []
    patch = present(imports, DEFENSE_PATCH)
    vprot = present(imports, api_set("VirtualProtect"))
    for label, pat, apis in (("AMSI patching", AMSI_RE, patch), ("ETW patching", ETW_RE, vprot)):
        if apis:
            hits, evs = string_hits(ctx, (pat,), idx)
            if hits:
                out.append((label, apis, evs))
    upd = present(imports, api_set("UpdateProcThreadAttribute"))
    if upd:
        init = present(imports, api_set("InitializeProcThreadAttributeList"))
        hits, evs = string_hits(ctx, (PPID_RE,), idx)
        if hits or init:
            out.append(("PPID spoofing", upd | init, evs))
    mitig = present(imports, api_set("SetProcessMitigationPolicy"))
    if mitig:
        out.append(("mitigation policy change", mitig, []))
    mapping = present(imports, UNHOOK_MAP)
    if mapping:
        hits, evs = string_hits(ctx, (NTDLL_PATH_RE,), idx)
        if hits:
            out.append(("ntdll unhooking", mapping, evs))
    return out


@check(
    id="PE-017",
    title="Defense evasion: AMSI/ETW patching, mitigation policy, PPID spoofing, unhooking",
    description=(
        "Imports and strings form a complete pattern for disabling AMSI/ETW, changing "
        "mitigation policies, spoofing the parent process or remapping ntdll "
        "(CL 6.5 AA-9, 14.2)."
    ),
    recommendation="Escalate to reverse engineering; expect EDR blind spots if executed.",
    applies_to=("pe_exe", "pe_dll"),
    default_severity=Severity.HIGH,
    score_category=ScoreCategory.CAPABILITY,
    rule_ref="11.3/capability/anti_analysis",
    dedup_key="defense_tamper",
    attack=("T1562.001", "T1134.004"),
    models=(PE,),
    checklist_ref="6.5 AA-9, 14.2",
)
def pe_defense_evasion(ctx: CheckContext) -> CheckOutcome:
    """Hit on any complete defense-evasion pattern."""
    pe = ctx.model(PE)
    imports = import_map(pe)
    evidence: list[Evidence] = []
    for label, apis, string_ev in _patterns(ctx, imports, strings_index(ctx)):
        evidence.append(
            ev(EvidenceForm.PATTERN, f"evasion pattern: {label}", kind=EvidenceKind.INFERRED)
        )
        evidence += import_evidence(imports, apis) + string_ev
    return finish(evidence)
