"""ELF-003: UPX or known packer (catalog 8.5).

What: ``UPX!`` magic in the first 1 KB (offset ~0xEC) or the last 1 KB;
``$Info: This file is packed with the UPX``; a single ``PT_LOAD`` RWX segment
with global entropy >= 7.0; and for magic-stripped UPX the ``l_info``
heuristic: the 12-byte structure right after the program headers
(``e_phoff + e_phnum * e_phentsize``; defaults 64/56 or 52/32) has
``version`` in 11..14 and a known ELF ``format`` id.

Why: very common in IoT malware; a removed UPX magic is an evasion indicator
(CL 4.3, 6.1).

Severity: medium.

FP: medium.
"""

from __future__ import annotations

from malscope.checks.gen._base import entropy_sampled, ev, finish
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import EvidenceForm, LocationKind, ScoreCategory, Severity
from malscope.core.modelkeys import ELF

UPX_INFO = b"$Info: This file is packed with the UPX"
#: UPX ``format`` ids for ELF targets (i386, amd64, arm, mips, ppc variants).
UPX_ELF_FORMATS = frozenset({10, 12, 13, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33})


@check(
    id="ELF-003",
    title="UPX or known packer in ELF",
    description=(
        "The ELF is packed with UPX (possibly with a removed magic) or another "
        "packer (CL 4.3, 6.1)."
    ),
    recommendation="Unpack (upx -d, restoring the magic if needed) and re-scan.",
    applies_to=("elf",),
    default_severity=Severity.MEDIUM,
    score_category=ScoreCategory.STRUCTURE,
    rule_ref="11.3/structure/packer",
    dedup_key="packer",
    attack=("T1027.002",),
    models=(ELF,),
    checklist_ref="4.3, 6.1",
)
def elf_upx_packer(ctx: CheckContext) -> CheckOutcome:
    """Hit on UPX magic, info string, RWX+entropy or the l_info heuristic."""
    elf = ctx.model(ELF)
    evidence = []
    head = ctx.data.head(1024)
    tail_start = max(0, ctx.data.size - 1024)
    for base, chunk in ((0, head), (tail_start, ctx.data.tail(1024))):
        idx = chunk.find(b"UPX!")
        if idx >= 0:
            evidence.append(
                ev(EvidenceForm.BYTES, "UPX! magic", offset=base + idx, loc=LocationKind.OFFSET)
            )
    info = ctx.data.find(UPX_INFO, 0, min(ctx.data.size, 1 << 20))
    if info >= 0:
        evidence.append(ev(EvidenceForm.STRING, "UPX $Info banner", offset=info))
    loads = [s for s in elf.segments if s.p_type == 1]
    if len(loads) == 1 and loads[0].flags & 7 == 7:
        ent, _ = entropy_sampled(ctx.data, budget=ctx.budget)
        if ent >= 7.0:
            evidence.append(ev(EvidenceForm.SEGMENT, f"single RWX PT_LOAD, entropy={ent:.2f}"))
    phoff = elf.phoff if elf.phoff is not None else (64 if elf.is_64bit else 52)
    phentsize = elf.phentsize if elf.phentsize is not None else (56 if elf.is_64bit else 32)
    l_info_off = phoff + len(elf.segments) * phentsize
    l_info = ctx.data.read(l_info_off, 12)
    if (
        len(l_info) == 12
        and 11 <= l_info[10] <= 14
        and l_info[11] in UPX_ELF_FORMATS
        and l_info[4:8] != b"UPX!"
    ):
        evidence.append(
            ev(
                EvidenceForm.BYTES,
                f"UPX l_info heuristic version={l_info[10]} format={l_info[11]} (magic removed)",
                offset=l_info_off,
            )
        )
    return finish(evidence)
