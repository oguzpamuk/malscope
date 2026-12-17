"""PE-003: High-entropy section (catalog 8.3).

What: every section with >= 1 KB raw data and entropy >= 7.2 (``min_entropy``)
is evidence (name, entropy, size); ``.rsrc`` is left to PE-024.

Why: high entropy in a code section indicates encrypted or compressed code
(CL 3.4, 4.1).

Severity: low; medium when a high-entropy section is executable
(``IMAGE_SCN_MEM_EXECUTE``) or named ``.text``.

FP: medium (legitimate packers, compressed data sections).
"""

from __future__ import annotations

from malscope.checks.gen._base import ev, finish
from malscope.checks.pe._patterns import section_name
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import EvidenceForm, LocationKind, ScoreCategory, Severity
from malscope.core.modelkeys import PE


@check(
    id="PE-003",
    title="High-entropy section",
    description=(
        "A section's byte entropy indicates compressed or encrypted content; in a code "
        "section this suggests packed code (CL 3.4, 4.1)."
    ),
    recommendation="Check for packer artefacts and consider unpacking in isolation.",
    applies_to=("pe_group",),
    default_severity=Severity.LOW,
    score_category=ScoreCategory.STRUCTURE,
    dedup_key="packer",
    attack=("T1027.002",),
    models=(PE,),
    checklist_ref="3.4, 4.1",
    params={"min_entropy": 7.2, "min_raw_size": 1024},
)
def pe_high_entropy_section(ctx: CheckContext) -> CheckOutcome:
    """Hit on high-entropy sections; escalate for executable/.text ones."""
    pe = ctx.model(PE)
    threshold = ctx.param("min_entropy", 7.2)
    min_raw = ctx.param("min_raw_size", 1024)
    evidence = []
    escalate = False
    for sec in pe.sections:
        name = section_name(sec.name)
        if name == ".rsrc" or sec.raw_size < min_raw or sec.entropy < threshold:
            continue
        raises = sec.is_executable or name == ".text"
        escalate |= raises
        evidence.append(
            ev(
                EvidenceForm.SECTION,
                (
                    f"{name} entropy={sec.entropy:.2f} raw_size={sec.raw_size} "
                    f"executable={sec.is_executable}"
                ),
                section=name,
                offset=sec.raw_offset,
                loc=LocationKind.PE_SECTION,
                raises=raises,
            )
        )
    return finish(
        evidence,
        severity=Severity.MEDIUM if escalate else None,
        reason="high entropy in an executable or .text section" if escalate else None,
    )
