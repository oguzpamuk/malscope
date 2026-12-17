"""PE-002: Non-standard or random section name (catalog 8.3).

What: a section name is evidence when it is empty (all NULs), contains
non-printable characters, or is neither a known compiler/linker name
(``.text .rdata .data .bss .rsrc .reloc .pdata .tls .idata ... .cfguard``) nor
a PE-001 packer name. MinGW long-name references ``/<n>`` are treated as known
(the catalog lists the common ``/4 ... /91``; any ``/<digits>`` is accepted to
avoid FPs on long-name tables). One evidence item is enough.

Why: random names can indicate custom crypters or modified packers (CL 4.1).

Severity: low.

FP: medium (rare compilers, game engines, Go/Rust toolchain sections).
"""

from __future__ import annotations

from malscope.checks.gen._base import ev, finish
from malscope.checks.pe._patterns import (
    KNOWN_SECTIONS,
    MINGW_LONG_NAME,
    PACKER_SECTIONS,
    section_name,
)
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import EvidenceForm, LocationKind, ScoreCategory, Severity
from malscope.core.modelkeys import PE


def classify(raw: str) -> str | None:
    """Return why a section name is anomalous, or ``None`` if it is known."""
    name = section_name(raw)
    if not name:
        return "empty name"
    if not name.isprintable() or not name.isascii():
        return "non-printable characters"
    if name in KNOWN_SECTIONS or name in PACKER_SECTIONS or MINGW_LONG_NAME.match(name):
        return None
    return "unknown name"


@check(
    id="PE-002",
    title="Non-standard or random section name",
    description=(
        "A section name is empty, non-printable or not produced by known compilers and "
        "linkers, which may indicate a custom crypter or modified packer (CL 4.1)."
    ),
    recommendation="Correlate with entropy (PE-003) and entry point location (PE-006).",
    applies_to=("pe_group",),
    default_severity=Severity.LOW,
    score_category=ScoreCategory.STRUCTURE,
    rule_ref="11.3/structure/section_anomaly",
    dedup_key="section_anomaly",
    attack=("T1027.002",),
    models=(PE,),
    checklist_ref="4.1",
)
def pe_nonstandard_section(ctx: CheckContext) -> CheckOutcome:
    """Hit on any anomalous section name."""
    pe = ctx.model(PE)
    evidence = []
    for sec in pe.sections:
        why = classify(sec.name)
        if why is not None:
            name = section_name(sec.name)
            evidence.append(
                ev(
                    EvidenceForm.SECTION,
                    f"{name.encode('unicode_escape').decode('ascii')!s} ({why})",
                    section=name,
                    offset=sec.raw_offset,
                    loc=LocationKind.PE_SECTION,
                )
            )
    return finish(evidence)
