"""PE-026: Overlay present and suspicious (catalog 8.3).

What: ``PeModel.overlay_offset/overlay_size`` minus the Authenticode
certificate table range. A remaining overlay >= 1 KB is a hit. Evidence:
offset, size, entropy (sampled), first-16-byte magic. Installer signatures
(GEN-015 list: NSIS, Inno, PyInstaller, SFX ...) found in the overlay head or
``ctx.features.installer`` keep the finding low and name the installer.

Why: hidden configuration or extra payload (CL 3.3, 4.1).

Severity: low; medium when >= 64 KB with entropy >= 7.2; high when the overlay
starts with ``MZ``/``PK``/OLE and no installer signature is present.

FP: medium (installers, self-extracting archives).

Suppresses: GEN-008, GEN-009 (same offset range).
"""

from __future__ import annotations

from malscope.checks.gen._base import entropy_sampled, ev, finish, hex_head, multi_find
from malscope.checks.gen._magic import INSTALLER_SIGNATURES, OLE_MAGIC
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import EvidenceForm, LocationKind, ScoreCategory, Severity
from malscope.core.modelkeys import PE
from malscope.core.parsed import PeModel


def overlay_ranges(pe: PeModel) -> list[tuple[int, int]]:
    """Overlay byte ranges with the certificate table removed."""
    if pe.overlay_offset is None or pe.overlay_size <= 0:
        return []
    start, end = pe.overlay_offset, pe.overlay_offset + pe.overlay_size
    if not pe.is_signed or pe.security_dir_offset is None:
        return [(start, end)]
    cs, ce = pe.security_dir_offset, pe.security_dir_offset + pe.security_dir_size
    out = []
    if cs > start:
        out.append((start, min(cs, end)))
    if ce < end:
        out.append((max(ce, start), end))
    return [(a, b) for a, b in out if b > a]


def installer_in(ctx: CheckContext, start: int, end: int) -> str | None:
    """Name of an installer signature in the overlay head/tail, if any."""
    found = multi_find(
        ctx.data,
        tuple(n for _, n in INSTALLER_SIGNATURES),
        budget=ctx.budget,
        start=start,
        end=min(end, start + 1024 * 1024),
        max_hits=1,
    )
    tail = multi_find(
        ctx.data,
        tuple(n for _, n in INSTALLER_SIGNATURES),
        budget=ctx.budget,
        start=max(start, end - 4096),
        end=end,
        max_hits=1,
    )
    for name, needle in INSTALLER_SIGNATURES:
        if needle in found or needle in tail:
            return name
    return ctx.features.installer


@check(
    id="PE-026",
    title="Suspicious overlay data",
    description=(
        "Data is appended after the last section (outside the signature); overlays can "
        "hide configuration or a second payload (CL 3.3, 4.1)."
    ),
    recommendation="Analyse the carved overlay child; identify installers before judging.",
    applies_to=("pe_group",),
    default_severity=Severity.LOW,
    score_category=ScoreCategory.STRUCTURE,
    rule_ref="11.3/structure/high_entropy_stub",
    dedup_key="embedded_pe",
    suppresses=("GEN-008", "GEN-009"),
    attack=("T1027.009",),
    models=(PE,),
    checklist_ref="3.3, 4.1",
    params={"min_size": 1024, "medium_size": 64 * 1024, "medium_entropy": 7.2},
)
def pe_overlay(ctx: CheckContext) -> CheckOutcome:
    """Grade the overlay by size, entropy, magic and installer presence."""
    pe = ctx.model(PE)
    ranges = overlay_ranges(pe)
    total = sum(b - a for a, b in ranges)
    if total < ctx.param("min_size", 1024):
        return CheckOutcome.passed()
    start, end = ranges[0]
    head = ctx.data.read(start, 16)
    ent, _ = entropy_sampled(ctx.data, start, end - start, max_bytes=8 << 20, budget=ctx.budget)
    installer = installer_in(ctx, start, end)
    magic = head[:2] == b"MZ" or head[:4] == b"PK\x03\x04" or head[:8] == OLE_MAGIC
    severity = None
    reason = None
    if installer is None and magic:
        severity, reason = Severity.HIGH, "overlay starts with an executable/archive/OLE magic"
    elif (
        installer is None
        and total >= ctx.param("medium_size", 64 * 1024)
        and ent >= ctx.param("medium_entropy", 7.2)
    ):
        severity, reason = Severity.MEDIUM, "large high-entropy overlay"
    evidence = [
        ev(
            EvidenceForm.METRIC,
            f"overlay offset=0x{start:x} size={total} entropy={ent:.2f} head={hex_head(head)}",
            offset=start,
            length=total,
            loc=LocationKind.PE_OVERLAY,
            hex_preview=hex_head(head),
            raises=severity is not None,
        )
    ]
    if installer is not None:
        evidence.append(ev(EvidenceForm.FIELD, f"installer={installer}"))
    return finish(
        evidence,
        severity=severity,
        reason=reason,
        detail="Installer signature present in the overlay." if installer else None,
    )
