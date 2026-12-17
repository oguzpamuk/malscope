"""GEN-011: Local high-entropy region (catalog 8.1).

What: entropy profile over 4 KB windows with a 2 KB step. When the global
entropy is below 6.5 and at least 8 consecutive windows (>= 16 KB) reach 7.5,
the region (offset, length) is reported. Windows overlapping known compressed
structures are skipped: PE resources starting with an image/archive magic and
extracted children with an image/archive type. Only the first
``max_scan_bytes`` (default 16 MB) are profiled to respect the check timeout.

Why: a sudden peak in an otherwise flat profile points to an embedded
encrypted blob (CL 3.4).

Severity: medium.

FP: medium (embedded certificates, images, compressed resources).
"""

from __future__ import annotations

from typing import Final

from malscope.checks.gen._base import entropy, entropy_sampled, ev, finish
from malscope.checks.gen._embedded import in_ranges
from malscope.checks.gen._magic import sniff
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import EvidenceForm, LocationKind, ScoreCategory, Severity
from malscope.core.filetypes import GROUPS, FileType
from malscope.core.modelkeys import PE

_COMPRESSED_KINDS: Final = frozenset({"image", "zip", "gzip", "zlib", "7z", "rar", "cab", "media"})
_COMPRESSED_TYPES: Final = GROUPS["archive"] | {
    FileType.IMAGE,
    FileType.OOXML,
    FileType.APK,
    FileType.JAR,
}


def _known_compressed(ctx: CheckContext) -> list[tuple[int, int]]:
    ranges: list[tuple[int, int]] = []
    pe = ctx.try_model(PE) if ctx.real_type in GROUPS["pe_group"] else None
    if pe is not None:
        for r in pe.resources:
            if sniff(ctx.data.read(r.offset, 64)) in _COMPRESSED_KINDS:
                ranges.append((r.offset, r.offset + r.size))
    for child in ctx.children:
        off = child.extraction.location.offset
        if off is not None and child.real_type in _COMPRESSED_TYPES:
            ranges.append((off, off + child.size))
    return ranges


def high_entropy_regions(
    ctx: CheckContext, *, window: int, step: int, threshold: float, min_windows: int, limit: int
) -> list[tuple[int, int, float]]:
    """Return ``(offset, length, max_entropy)`` runs of high-entropy windows."""
    skip = _known_compressed(ctx)
    regions: list[tuple[int, int, float]] = []
    run_start = -1
    run_count = 0
    run_max = 0.0
    stop = min(ctx.data.size, limit)
    pos = 0
    while pos + window <= stop:
        if pos % (256 * step) == 0:
            ctx.budget.check()
        value = entropy(ctx.data.read(pos, window))
        high = value >= threshold and not (
            in_ranges(pos, skip) or in_ranges(pos + window - 1, skip)
        )
        if high:
            if run_count == 0:
                run_start, run_max = pos, 0.0
            run_count += 1
            run_max = max(run_max, value)
        else:
            if run_count >= min_windows:
                regions.append((run_start, (run_count - 1) * step + window, run_max))
            run_count = 0
        pos += step
    if run_count >= min_windows:
        regions.append((run_start, (run_count - 1) * step + window, run_max))
    return regions


@check(
    id="GEN-011",
    title="Local high-entropy region inside low-entropy content",
    description=(
        "A contiguous region of high byte entropy stands out from an otherwise "
        "low-entropy artifact, which points to an embedded encrypted blob (CL 3.4)."
    ),
    recommendation="Carve the reported region and try known decodings (XOR, base64, zlib).",
    applies_to=("pe_group", "elf", "ole_office", "rtf", "script_group", "html", "svg", "unknown"),
    default_severity=Severity.MEDIUM,
    score_category=ScoreCategory.STRUCTURE,
    rule_ref="11.3/structure/high_entropy_stub",
    attack=("T1027.013",),
    checklist_ref="3.4",
    params={
        "global_max": 6.5,
        "window_threshold": 7.5,
        "min_windows": 8,
        "max_scan_bytes": 16 * 1024 * 1024,
    },
)
def gen_local_entropy(ctx: CheckContext) -> CheckOutcome:
    """Hit on runs of >= ``min_windows`` high-entropy windows in a low-entropy file."""
    global_value, _ = entropy_sampled(ctx.data, budget=ctx.budget)
    if global_value >= ctx.param("global_max", 6.5):
        return CheckOutcome.passed()
    regions = high_entropy_regions(
        ctx,
        window=4096,
        step=2048,
        threshold=ctx.param("window_threshold", 7.5),
        min_windows=ctx.param("min_windows", 8),
        limit=ctx.param("max_scan_bytes", 16 * 1024 * 1024),
    )
    return finish(
        ev(
            EvidenceForm.METRIC,
            f"region offset=0x{off:x} length={length} max_entropy={peak:.2f} "
            f"global_entropy={global_value:.2f}",
            offset=off,
            length=length,
            loc=LocationKind.OFFSET,
        )
        for off, length, peak in regions
    )
