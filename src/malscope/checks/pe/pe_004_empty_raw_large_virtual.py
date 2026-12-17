"""PE-004: Empty raw data with a large virtual size (catalog 8.3).

What: an executable or writable section with ``SizeOfRawData == 0`` and
``VirtualSize >= 64 KB``; or any section with ``VirtualSize /
max(SizeOfRawData, 1) >= 10`` and ``VirtualSize >= 256 KB``. ``.bss``, ``.tls``
and a non-executable ``.data`` are excluded.

Why: memory reserved for code that is unpacked at run time (UPX0 pattern)
(CL 4.1, 6.1).

Severity: medium.

FP: low-medium.
"""

from __future__ import annotations

from malscope.checks.gen._base import ev, finish
from malscope.checks.pe._patterns import section_name
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import EvidenceForm, LocationKind, ScoreCategory, Severity
from malscope.core.modelkeys import PE

_KB = 1024


@check(
    id="PE-004",
    title="Section with empty raw data and large virtual size",
    description=(
        "A section reserves much more memory than it stores on disk, which is typical "
        "for run-time unpacking (CL 4.1, 6.1)."
    ),
    recommendation="Check for packer stubs and unpack in an isolated environment.",
    applies_to=("pe_group",),
    default_severity=Severity.MEDIUM,
    score_category=ScoreCategory.STRUCTURE,
    rule_ref="11.3/structure/section_anomaly",
    dedup_key="section_anomaly",
    attack=("T1027.002",),
    models=(PE,),
    checklist_ref="4.1, 6.1",
)
def pe_empty_raw_large_virtual(ctx: CheckContext) -> CheckOutcome:
    """Hit on sections matching either size condition."""
    pe = ctx.model(PE)
    evidence = []
    for sec in pe.sections:
        name = section_name(sec.name)
        if name in (".bss", ".tls") or (name == ".data" and not sec.is_executable):
            continue
        cond_a = (
            sec.raw_size == 0
            and sec.virtual_size >= 64 * _KB
            and (sec.is_executable or sec.is_writable)
        )
        cond_b = sec.virtual_size >= 256 * _KB and sec.virtual_size / max(sec.raw_size, 1) >= 10
        if cond_a or cond_b:
            evidence.append(
                ev(
                    EvidenceForm.SECTION,
                    f"{name} raw_size={sec.raw_size} virtual_size={sec.virtual_size} "
                    f"characteristics=0x{sec.characteristics:08x}",
                    section=name,
                    offset=sec.raw_offset,
                    loc=LocationKind.PE_SECTION,
                )
            )
    return finish(evidence)
