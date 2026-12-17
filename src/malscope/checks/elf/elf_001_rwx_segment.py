"""ELF-001: RWX segment or executable stack (catalog 8.5).

What: a ``PT_LOAD`` segment with ``p_flags & (PF_R|PF_W|PF_X) == 7``, or a
``PT_GNU_STACK`` segment with ``PF_X`` (``ElfModel.has_exec_stack``).

Why: packer and shellcode loader indicator; modern compilers do not emit it
(CL 4.3).

Severity: medium.

FP: medium (old toolchains, some JITs).
"""

from __future__ import annotations

from malscope.checks.gen._base import ev, finish
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import EvidenceForm, LocationKind, ScoreCategory, Severity
from malscope.core.modelkeys import ELF

PT_LOAD = 1
PT_GNU_STACK = 0x6474E551


@check(
    id="ELF-001",
    title="RWX segment or executable stack",
    description=(
        "A loadable segment is writable and executable, or the stack is " "executable (CL 4.3)."
    ),
    recommendation="Check for packers (ELF-003) and self-modifying loaders.",
    applies_to=("elf",),
    default_severity=Severity.MEDIUM,
    score_category=ScoreCategory.STRUCTURE,
    rule_ref="11.3/structure/section_anomaly",
    attack=("T1027.002",),
    models=(ELF,),
    checklist_ref="4.3",
)
def elf_rwx_segment(ctx: CheckContext) -> CheckOutcome:
    """Hit on RWX PT_LOAD segments and executable stacks."""
    elf = ctx.model(ELF)
    evidence = [
        ev(
            EvidenceForm.SEGMENT,
            f"PT_LOAD flags=RWX offset=0x{s.offset:x} filesz={s.filesz} memsz={s.memsz}",
            offset=s.offset,
            loc=LocationKind.OFFSET,
        )
        for s in elf.segments
        if s.p_type == PT_LOAD and s.flags & 7 == 7
    ]
    if elf.has_exec_stack or any(s.p_type == PT_GNU_STACK and s.flags & 1 for s in elf.segments):
        evidence.append(ev(EvidenceForm.SEGMENT, "PT_GNU_STACK is executable"))
    return finish(evidence)
