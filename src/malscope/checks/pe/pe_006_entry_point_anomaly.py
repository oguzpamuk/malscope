"""PE-006: Entry point in an anomalous location (catalog 8.3).

What: the section holding ``AddressOfEntryPoint`` is determined. Hit when
(a) it is the last section and not ``.text``/``CODE``/``.itext``; (b) the EP is
in no section (header or overlay); (c) the section is not executable; (d) a
``pe_exe`` has ``EP == 0``. For ``pe_dll`` ``EP == 0`` is normal (passed);
resource-only DLLs (no exports, no executable section) are dynamically not
applicable.

Why: packer and file-infector indicator (CL 4.1).

Severity: medium.

FP: low-medium (some installers; .NET EPs are always in ``.text``).
"""

from __future__ import annotations

from malscope.checks.gen._base import ev, finish
from malscope.checks.pe._patterns import section_name
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import EvidenceForm, ScoreCategory, Severity
from malscope.core.filetypes import FileType
from malscope.core.modelkeys import PE
from malscope.core.parsed import PeModel, PeSection

_CODE_NAMES = frozenset({".text", "CODE", ".itext"})


def ep_section(pe: PeModel) -> tuple[int, PeSection] | None:
    """Return ``(index, section)`` that contains the entry point RVA."""
    for i, sec in enumerate(pe.sections):
        span = max(sec.virtual_size, sec.raw_size)
        if sec.virtual_address <= pe.entry_point_rva < sec.virtual_address + span:
            return i, sec
    return None


@check(
    id="PE-006",
    title="Entry point in an anomalous location",
    description=(
        "The entry point lies outside the normal code section (last section, no section, "
        "non-executable section or zero), a packer/infector indicator (CL 4.1)."
    ),
    recommendation="Inspect the entry-point code region; check for unpacking stubs.",
    applies_to=("pe_group",),
    default_severity=Severity.MEDIUM,
    score_category=ScoreCategory.STRUCTURE,
    rule_ref="11.3/structure/section_anomaly",
    dedup_key="section_anomaly",
    attack=("T1027.002",),
    models=(PE,),
    checklist_ref="4.1",
)
def pe_entry_point_anomaly(ctx: CheckContext) -> CheckOutcome:
    """Evaluate conditions (a)-(d) for the entry point."""
    pe = ctx.model(PE)
    has_code = any(s.is_executable for s in pe.sections)
    if pe.is_dll and not pe.exports and not has_code:
        return CheckOutcome.not_applicable("resource-only DLL")
    ep = pe.entry_point_rva
    if ep == 0:
        if ctx.real_type is FileType.PE_EXE:
            return finish([ev(EvidenceForm.FIELD, "AddressOfEntryPoint=0 in an EXE")])
        return CheckOutcome.passed()
    found = ep_section(pe)
    if found is None:
        return finish([ev(EvidenceForm.FIELD, f"entry point RVA 0x{ep:x} lies in no section")])
    idx, sec = found
    name = section_name(sec.name)
    reasons = []
    if idx == len(pe.sections) - 1 and len(pe.sections) > 1 and name not in _CODE_NAMES:
        reasons.append("last section")
    if not sec.is_executable:
        reasons.append("non-executable section")
    if not reasons:
        return CheckOutcome.passed()
    return finish(
        [
            ev(
                EvidenceForm.SECTION,
                f"entry point RVA 0x{ep:x} in {name} ({', '.join(reasons)})",
                section=name,
            )
        ]
    )
