"""PE-005: RWX section (catalog 8.3). Reference implementation of the check API.

What: ``Characteristics`` has READ, WRITE and EXECUTE set. Evidence: section
name, characteristics hex value, entropy.

Why: writable + executable memory is needed by self-modifying code and
unpacking stubs; modern compilers do not emit it (CL 4.1).

Severity: medium; high when the RWX section contains the entry point.

FP: medium (old Delphi/VB/Watcom binaries, some packers).

ADR-22: the PE model has a stdlib backend, so no ``requires=("pefile",)``.
"""

from __future__ import annotations

from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import EvidenceForm, EvidenceKind, LocationKind, ScoreCategory, Severity
from malscope.core.modelkeys import PE
from malscope.core.models import Evidence, FindingDraft, Location

_RWX = 0x20000000 | 0x40000000 | 0x80000000


@check(
    id="PE-005",
    slug="PE.SECTION.RWX",
    title="Section is readable, writable and executable (RWX)",
    description=(
        "A PE section with READ|WRITE|EXECUTE characteristics indicates "
        "self-modifying code or an unpacking stub; modern compilers do not emit it. "
        "Escalated to high when the RWX section contains the entry point. CL 4.1."
    ),
    recommendation=(
        "Check for packer artefacts (PE-001/PE-003); consider unpacking in an isolated "
        "environment and escalate to reverse engineering."
    ),
    applies_to=("pe_group",),
    default_severity=Severity.MEDIUM,
    score_category=ScoreCategory.STRUCTURE,
    rule_ref="11.3/structure/section_anomaly",
    dedup_key="section_anomaly",
    attack=("T1027.002",),
    models=(PE,),
    checklist_ref="4.1",
)
def pe_rwx_section(ctx: CheckContext) -> CheckOutcome:
    """Flag every RWX section; escalate if it holds the entry point."""
    pe = ctx.model(PE)
    evidence: list[Evidence] = []
    ep_in_rwx = False
    for sec in pe.sections:
        if sec.characteristics & _RWX != _RWX:
            continue
        holds_ep = (
            sec.virtual_address
            <= pe.entry_point_rva
            < sec.virtual_address + max(sec.virtual_size, sec.raw_size)
        )
        ep_in_rwx |= holds_ep
        evidence.append(
            Evidence(
                form=EvidenceForm.SECTION,
                value=(
                    f"{sec.name} characteristics=0x{sec.characteristics:08x} "
                    f"entropy={sec.entropy:.2f}"
                ),
                kind=EvidenceKind.STATIC_STRUCTURE,
                location=Location(
                    kind=LocationKind.PE_SECTION, section=sec.name, offset=sec.raw_offset
                ),
                raises_severity=holds_ep,
            )
        )
    if not evidence:
        return CheckOutcome.passed()
    return CheckOutcome.hit(
        FindingDraft(
            evidence=tuple(evidence),
            severity=Severity.HIGH if ep_in_rwx else None,
            severity_reason="RWX section contains the entry point" if ep_in_rwx else None,
        )
    )
