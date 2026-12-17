"""GEN-008: Data after the end of the format (trailing data) (catalog 8.1).

What: locates the format end - JPEG ``EOI`` after the last scan, PNG ``IEND``
chunk + CRC, GIF trailer ``3B`` (block walk), PDF last ``%%EOF`` (+ up to 2 KB
whitespace/NUL; ``PdfModel.bytes_after_last_eof`` preferred), ZIP EOCD +
comment, gzip member end (deflate followed, bounded), RTF closing brace of the
top-level group, 7z start header, RAR end-of-archive block, LNK
``LnkModel.structure_size``. More than 16 bytes after the end is a hit; the
extractor carves them as a child. PE overlays are handled by PE-026.

Why: payload or configuration appended to an image or document is the simplest
hiding technique (CL 3.3, 4.25).

Severity: low; medium when the trailing data is >= 1 KB with entropy >= 7.0 or
starts with a recognised magic.

FP: medium - camera vendor data after JPEG EOI, NUL padding after PDF
``%%EOF``. Small, low-entropy tails stay low.
"""

from __future__ import annotations

from malscope.checks.gen._base import entropy_sampled, ev, finish, hex_head
from malscope.checks.gen._formats import format_end
from malscope.checks.gen._magic import sniff
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import EvidenceForm, LocationKind, ScoreCategory, Severity
from malscope.core.filetypes import FileType
from malscope.core.modelkeys import LNK, PDF


def _end_offset(ctx: CheckContext) -> int | None:
    if ctx.real_type is FileType.LNK:
        lnk = ctx.try_model(LNK)
        return lnk.structure_size if lnk is not None and lnk.structure_size > 0 else None
    if ctx.real_type is FileType.PDF:
        pdf = ctx.try_model(PDF)
        if pdf is not None and pdf.bytes_after_last_eof is not None:
            return max(0, ctx.data.size - pdf.bytes_after_last_eof)
    return format_end(ctx.real_type, ctx.data, ctx.budget)


@check(
    id="GEN-008",
    title="Data appended after the end of the file format",
    description=(
        "Bytes follow the structural end of the format; appended data is a simple way to "
        "carry a payload or configuration inside an innocuous file (CL 3.3, 4.25)."
    ),
    recommendation="Inspect the carved trailing-data child; check its type and entropy.",
    applies_to=("image", "pdf", "zip", "rar", "7z", "gzip", "lnk", "rtf"),
    default_severity=Severity.LOW,
    score_category=ScoreCategory.STRUCTURE,
    attack=("T1027.009",),
    checklist_ref="3.3, 4.25",
    params={"min_trailing": 16, "escalate_size": 1024, "escalate_entropy": 7.0},
)
def gen_trailing_data(ctx: CheckContext) -> CheckOutcome:
    """Hit if more than ``min_trailing`` bytes follow the format end."""
    end = _end_offset(ctx)
    if end is None:
        return CheckOutcome.passed()
    trailing = ctx.data.size - end
    if trailing <= ctx.param("min_trailing", 16):
        return CheckOutcome.passed()
    head = ctx.data.read(end, 64)
    magic = sniff(head)
    ent, _ = entropy_sampled(ctx.data, end, trailing, max_bytes=8 << 20, budget=ctx.budget)
    big_random = trailing >= ctx.param("escalate_size", 1024) and ent >= ctx.param(
        "escalate_entropy", 7.0
    )
    escalate = big_random or magic is not None
    evidence = [
        ev(
            EvidenceForm.METRIC,
            f"trailing_bytes={trailing} entropy={ent:.2f} magic={magic or 'none'}",
            offset=end,
            loc=LocationKind.TRAILING_DATA,
            length=trailing,
            hex_preview=hex_head(head),
            raises=escalate,
        )
    ]
    reason = None
    if escalate:
        reason = "trailing data starts with a known magic" if magic else "large high-entropy tail"
    return finish(evidence, severity=Severity.MEDIUM if escalate else None, reason=reason)
