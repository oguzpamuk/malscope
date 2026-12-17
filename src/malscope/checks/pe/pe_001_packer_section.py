"""PE-001: Known packer / protector section name (catalog 8.3).

What: section names (NULs stripped) are compared with the packer list (UPX0/1/2,
``UPX!``, ``.themida``, ``.vmp0-2``, ``.enigma1/2``, ``.aspack``, ``.MPRESS1/2``,
``.petite``, ``.nsp0/1``, ``.y0da``, ``.kkrunchy``, ``.Upack``, ``.pec1/2``,
``.ConfuserEx`` ...); the ``UPX!`` signature is also searched in the first
1 KB and the first 4 KB of each section. Evidence: section name and packer.

Why: packers hide code and reduce static visibility (CL 4.1, 6.1).

Severity: medium; when every piece of evidence is UPX the finding is low
(UPX is common and trivially unpacked; catalog "UPX ise low"; scored via
``packer_upx`` in weights).

FP: medium (legitimately packed software, game protection, licensing).
"""

from __future__ import annotations

from malscope.checks.gen._base import ev, finish
from malscope.checks.pe._patterns import PACKER_SECTIONS, section_name
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import EvidenceForm, LocationKind, ScoreCategory, Severity
from malscope.core.modelkeys import PE


@check(
    id="PE-001",
    title="Known packer or protector section name",
    description=(
        "Section names or signatures of a known packer/protector were found; packed code "
        "hides its logic from static analysis (CL 4.1, 6.1)."
    ),
    recommendation="Unpack with the packer-specific tool (e.g. upx -d) in isolation and re-scan.",
    applies_to=("pe_group",),
    default_severity=Severity.MEDIUM,
    score_category=ScoreCategory.STRUCTURE,
    rule_ref="11.3/structure/packer",
    dedup_key="packer",
    attack=("T1027.002",),
    models=(PE,),
    checklist_ref="4.1, 6.1",
)
def pe_packer_section(ctx: CheckContext) -> CheckOutcome:
    """Hit on packer section names or ``UPX!`` signatures."""
    pe = ctx.model(PE)
    evidence = []
    packers: set[str] = set()
    for sec in pe.sections:
        name = section_name(sec.name)
        packer = PACKER_SECTIONS.get(name)
        if packer is None:
            continue
        packers.add(packer)
        evidence.append(
            ev(
                EvidenceForm.SECTION,
                f"{name} packer={packer}",
                section=name,
                offset=sec.raw_offset,
                loc=LocationKind.PE_SECTION,
            )
        )
    regions = [(0, 1024)] + [
        (s.raw_offset, min(s.raw_size, 4096)) for s in pe.sections if s.raw_size
    ]
    for start, length in regions:
        idx = ctx.data.read(start, length).find(b"UPX!")
        if idx >= 0:
            packers.add("UPX")
            evidence.append(
                ev(
                    EvidenceForm.BYTES,
                    "UPX! signature packer=UPX",
                    offset=start + idx,
                    loc=LocationKind.OFFSET,
                )
            )
    upx_only = packers == {"UPX"}
    return finish(
        evidence,
        severity=Severity.LOW if upx_only else None,
        reason="UPX only (common, trivially unpacked)" if upx_only else None,
    )
