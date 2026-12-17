r"""GEN-009: Embedded PE header at offset > 0 (catalog 8.1).

What: ``MZ`` at offset > 0 whose ``e_lfanew`` (offset + 0x3C) lies in
0x40..0x400 and points to ``PE\0\0``. The DOS stub text ``This program cannot
be run in DOS mode`` preceded by ``MZ`` within 0x80 bytes (header with a
broken ``e_lfanew``) is added as supporting evidence. For PE artifacts the
resource and overlay ranges are skipped (PE-024 / PE-026 own them) and the
artifact's own stub is ignored. Children already extracted at the offset are
not excluded: the finding documents the embedding.

Why: a complete PE inside a document, image, script or data file is a dropper
indicator (CL 3.3, 4.27).

Severity: high.

FP: medium - installers, memory dumps, AV signature databases; when the
artifact is an installer (``ctx.features.installer``) the finding stays and the
description says so.

Suppresses: GEN-007 (same ``pe signature at offset`` evidence).
"""

from __future__ import annotations

from malscope.checks.gen._base import ev, finish, multi_find
from malscope.checks.gen._embedded import (
    SIGNATURES,
    embedded_value,
    excluded_ranges,
    in_ranges,
    scan_signatures,
)
from malscope.checks.gen._magic import DOS_STUB
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import EvidenceForm, LocationKind, ScoreCategory, Severity
from malscope.core.filetypes import GROUPS
from malscope.core.modelkeys import PE

_PE_SIG = tuple(s for s in SIGNATURES if s.kind == "pe")


def _child_owned(ctx: CheckContext) -> list[tuple[int, int]]:
    """Interior of extracted children: the child re-detects a PE inside it (ANL-11).

    A PE at a non-zero offset *inside* a child (``<trailing@67>`` of a PNG) is
    reported once, on the child (the most specific artifact, catalog 8: one
    observation, one finding). The child's first byte is not excluded: a PE
    that *starts* the child is not visible to the child's GEN-009.
    """
    out = []
    for child in ctx.children:
        loc = child.extraction.location
        if loc.offset is not None and not child.extraction.decode_chain:
            out.append((loc.offset + 1, loc.offset + max(loc.length or 0, child.size, 1)))
    return out


def _pe_exclusions(ctx: CheckContext) -> list[tuple[int, int]]:
    if ctx.real_type in GROUPS["archive"] | GROUPS["diskimage"]:
        # Members of a ZIP/ISO are normal container parts: they are analysed as
        # child artifacts and ARC-003 reports executable members.
        return excluded_ranges(ctx)
    if ctx.real_type not in GROUPS["pe_group"]:
        return _child_owned(ctx)
    pe = ctx.try_model(PE)
    if pe is None:
        return []
    ranges = [(r.offset, r.offset + r.size) for r in pe.resources] + _child_owned(ctx)
    if pe.overlay_offset is not None:
        ranges.append((pe.overlay_offset, pe.overlay_offset + pe.overlay_size))
    return ranges


@check(
    id="GEN-009",
    title="Embedded PE header at a non-zero offset",
    description=(
        "A complete DOS/PE header was found inside the artifact; a PE carried inside a "
        "document, image, script or data file indicates a dropper (CL 3.3, 4.27)."
    ),
    recommendation=(
        "Carve the embedded PE from the reported offset and analyse it as a separate "
        "artifact; escalate to reverse engineering."
    ),
    applies_to=("*",),
    default_severity=Severity.HIGH,
    score_category=ScoreCategory.STRUCTURE,
    rule_ref="11.3/structure/high_entropy_stub",
    dedup_key="embedded_pe",
    suppresses=("GEN-007",),
    attack=("T1027.009",),
    checklist_ref="3.3, 4.27",
)
def gen_embedded_pe(ctx: CheckContext) -> CheckOutcome:
    """Hit for validated embedded PE headers (resource/overlay excluded for PEs)."""
    exclude = _pe_exclusions(ctx)
    hits = scan_signatures(ctx, _PE_SIG, exclude=exclude)
    evidence = [
        ev(EvidenceForm.BYTES, embedded_value("pe", off), offset=off, loc=LocationKind.OFFSET)
        for _, off in hits
    ]
    pe_offsets = {off for _, off in hits}
    stubs = multi_find(ctx.data, (DOS_STUB,), budget=ctx.budget).get(DOS_STUB, [])
    for off in stubs:
        if off < 0x200 or in_ranges(off, exclude):
            continue
        window = ctx.data.read(max(0, off - 0x80), 0x80)
        mz = window.rfind(b"MZ")
        if mz < 0:
            continue
        header = max(0, off - 0x80) + mz
        if header in pe_offsets:
            continue
        evidence.append(
            ev(
                EvidenceForm.STRING,
                f"DOS stub text after MZ at offset 0x{header:x}",
                offset=off,
                loc=LocationKind.OFFSET,
            )
        )
    detail = (
        "The artifact carries an installer/SFX signature; embedded PEs are common there."
        if ctx.features.installer and evidence
        else None
    )
    return finish(evidence, detail=detail)
