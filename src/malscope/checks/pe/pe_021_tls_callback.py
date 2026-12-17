"""PE-021: TLS callback present (catalog 8.3).

What: ``AddressOfCallBacks`` is set and the callback array holds at least one
non-zero address (``PeModel.tls_callbacks``; values >= ``ImageBase`` are VAs
and converted to RVAs). Evidence: callback RVA and its section; a note is
added when the callback lies outside the entry point's section.

Why: code may run before the entry point (anti-debug, unpacking); MinGW,
Delphi and Rust also use TLS callbacks, hence low (CL 4.1, 6.2).

Severity: low.

FP: high.
"""

from __future__ import annotations

from malscope.checks.gen._base import ev, finish
from malscope.checks.pe._patterns import section_name
from malscope.checks.pe.pe_006_entry_point_anomaly import ep_section
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import EvidenceForm, ScoreCategory, Severity
from malscope.core.modelkeys import PE
from malscope.core.parsed import PeModel


def rva_section(pe: PeModel, rva: int) -> str | None:
    """Name of the section containing ``rva``."""
    for sec in pe.sections:
        if sec.virtual_address <= rva < sec.virtual_address + max(sec.virtual_size, sec.raw_size):
            return section_name(sec.name)
    return None


@check(
    id="PE-021",
    title="TLS callback present",
    description="TLS callbacks run code before the entry point (CL 4.1, 6.2).",
    recommendation="Set breakpoints on TLS callbacks during dynamic analysis.",
    applies_to=("pe_group", "!dotnet"),
    default_severity=Severity.LOW,
    score_category=ScoreCategory.STRUCTURE,
    attack=("T1622",),
    models=(PE,),
    checklist_ref="4.1, 6.2",
)
def pe_tls_callback(ctx: CheckContext) -> CheckOutcome:
    """Hit on non-zero TLS callbacks."""
    pe = ctx.model(PE)
    callbacks = [c for c in pe.tls_callbacks if c]
    if not callbacks:
        return CheckOutcome.passed()
    found = ep_section(pe)
    ep_name = section_name(found[1].name) if found else None
    evidence = []
    outside = False
    for cb in callbacks:
        rva = cb - pe.image_base if cb >= pe.image_base else cb
        sec = rva_section(pe, rva)
        outside |= sec != ep_name
        evidence.append(
            ev(
                EvidenceForm.FIELD,
                f"TLS callback RVA 0x{rva:x} in {sec or 'no section'}",
                section=sec,
            )
        )
    detail = "A TLS callback lies outside the entry point's section." if outside else None
    return finish(evidence, detail=detail)
