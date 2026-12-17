"""GEN-013: Inflated file / binary padding (catalog 8.1).

What: the data is scanned in 64 KB blocks; a block counts towards a run when it
is a single repeated byte or a repetition of a pattern of <= 16 bytes (period
test ``block[p:] == block[:-p]``) continuing the phase of the previous block.
Hit when (a) the file is >= 100 MB and a run is >= 10 MB, or (b) the longest
run is >= 50 % of the file and >= 1 MB. Evidence: location (overlay / PE
section / offset), pattern hex and run length.

Why: files are inflated to exceed AV and sandbox size limits (CL 3.1, 6.13).

Severity: medium; high when the real type is in ``EXEC_TYPES`` and the padding
ratio is >= 50 %. Disk images stay medium.

FP: low (disk images, databases).
"""

from __future__ import annotations

from malscope.checks.gen._base import ev, finish
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import EvidenceForm, LocationKind, ScoreCategory, Severity
from malscope.core.filetypes import EXEC_TYPES, GROUPS
from malscope.core.modelkeys import PE

_MB = 1024 * 1024


def _period(block: bytes) -> int | None:
    for p in range(1, 17):
        if len(block) > p and block[p:] == block[:-p]:
            return p
    return None


def longest_run(ctx: CheckContext, block_size: int) -> tuple[int, int, bytes]:
    """Return ``(offset, length, pattern)`` of the longest repeated-pattern run."""
    best = (0, 0, b"")
    start, length, pattern = 0, 0, b""
    pos = 0
    size = ctx.data.size
    while pos < size:
        if (pos // block_size) % 64 == 0:
            ctx.budget.check()
        block = ctx.data.read(pos, block_size)
        period = _period(block) if len(block) == block_size else None
        cont = False
        if period is not None and length:
            phase = length % len(pattern)
            cont = (
                len(pattern) == period and block[:period] == (pattern * 2)[phase : phase + period]
            )
        if cont:
            length += len(block)
        elif period is not None:
            start, length, pattern = pos, len(block), block[:period]
        else:
            length = 0
        if length > best[1]:
            best = (start, length, pattern)
        pos += len(block)
    return best


def _where(ctx: CheckContext, off: int) -> str:
    if ctx.real_type not in GROUPS["pe_group"]:
        return f"offset 0x{off:x}"
    pe = ctx.try_model(PE)
    if pe is None:
        return f"offset 0x{off:x}"
    if pe.overlay_offset is not None and off >= pe.overlay_offset:
        return f"overlay at 0x{off:x}"
    for sec in pe.sections:
        if sec.raw_offset <= off < sec.raw_offset + sec.raw_size:
            return f"section {sec.name} at 0x{off:x}"
    return f"offset 0x{off:x}"


@check(
    id="GEN-013",
    title="File is inflated with binary padding",
    description=(
        "A long run of a repeated byte or short pattern inflates the file, a technique "
        "used to exceed scanner and sandbox size limits (CL 3.1, 6.13)."
    ),
    recommendation="Strip the padding and analyse the remaining content.",
    applies_to=("*",),
    default_severity=Severity.MEDIUM,
    score_category=ScoreCategory.STRUCTURE,
    attack=("T1027.001",),
    checklist_ref="3.1, 6.13",
    params={
        "large_file": 100 * _MB,
        "large_run": 10 * _MB,
        "min_ratio_run": _MB,
        "block_size": 64 * 1024,
    },
)
def gen_binary_padding(ctx: CheckContext) -> CheckOutcome:
    """Hit on padding runs per conditions (a) or (b)."""
    size = ctx.data.size
    min_ratio_run = ctx.param("min_ratio_run", _MB)
    if size < min_ratio_run:
        return CheckOutcome.passed()
    off, length, pattern = longest_run(ctx, ctx.param("block_size", 64 * 1024))
    ratio = length / size if size else 0.0
    cond_a = size >= ctx.param("large_file", 100 * _MB) and length >= ctx.param(
        "large_run", 10 * _MB
    )
    cond_b = ratio >= 0.5 and length >= min_ratio_run
    if not (cond_a or cond_b):
        return CheckOutcome.passed()
    escalate = (
        ctx.real_type in EXEC_TYPES and ctx.real_type not in GROUPS["diskimage"] and ratio >= 0.5
    )
    return finish(
        [
            ev(
                EvidenceForm.METRIC,
                f"padding pattern={pattern.hex()} length={length} ratio={ratio:.2f} "
                f"at {_where(ctx, off)}",
                offset=off,
                length=length,
                loc=LocationKind.OFFSET,
                raises=escalate,
            )
        ],
        severity=Severity.HIGH if escalate else None,
        reason="executable type with padding >= 50% of the file" if escalate else None,
    )
