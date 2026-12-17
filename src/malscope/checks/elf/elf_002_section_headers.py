"""ELF-002: Section header table missing or corrupt (catalog 8.5).

What: ``e_shnum == 0``, ``e_shoff == 0``, ``e_shoff + e_shnum * e_shentsize`` >
file size, or ``e_shstrndx >= e_shnum`` (``SHN_XINDEX`` 0xffff ignored).
Uses ``ElfModel.section_count`` and the optional raw header fields
``shoff/shentsize/shstrndx``. For kernel modules (``ET_REL``) ``e_shnum == 0``
is always a hit.

Why: deliberate manipulation to break analysis tools (``sstrip``) (CL 4.3).

Severity: medium.

FP: low-medium (embedded firmware).
"""

from __future__ import annotations

from malscope.checks.gen._base import ev, finish
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import EvidenceForm, ScoreCategory, Severity
from malscope.core.modelkeys import ELF


@check(
    id="ELF-002",
    title="ELF section header table missing or corrupt",
    description=(
        "Section headers are absent or inconsistent, typical for "
        "stripped/manipulated binaries (CL 4.3)."
    ),
    recommendation="Analyse via program headers; expect anti-analysis manipulation.",
    applies_to=("elf",),
    default_severity=Severity.MEDIUM,
    score_category=ScoreCategory.STRUCTURE,
    dedup_key="section_anomaly",
    attack=("T1027",),
    models=(ELF,),
    checklist_ref="4.3",
)
def elf_section_headers(ctx: CheckContext) -> CheckOutcome:
    """Evaluate section header table consistency."""
    elf = ctx.model(ELF)
    n = elf.section_count
    evidence = []
    if n == 0:
        evidence.append(ev(EvidenceForm.FIELD, f"e_shnum=0 (e_type={elf.e_type})"))
    if elf.shoff == 0:
        evidence.append(ev(EvidenceForm.FIELD, "e_shoff=0"))
    if elf.shoff and elf.shentsize is not None and elf.shoff + n * elf.shentsize > ctx.data.size:
        evidence.append(
            ev(
                EvidenceForm.FIELD,
                (
                    f"section table end 0x{elf.shoff + n * elf.shentsize:x} beyond file size "
                    f"0x{ctx.data.size:x}"
                ),
            )
        )
    if n and elf.shstrndx is not None and elf.shstrndx != 0xFFFF and elf.shstrndx >= n:
        evidence.append(ev(EvidenceForm.FIELD, f"e_shstrndx={elf.shstrndx} >= e_shnum={n}"))
    return finish(evidence)
