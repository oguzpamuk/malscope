"""ARC-005: Zip bomb / excessive compression ratio (catalog 8.13, PRD NFR-03).

What/why: an entry with ``declared_size / compressed_size >= 100`` and
``declared_size > 10 MB`` (limits from ``Limits``), a total declared size above
``max_total_unpacked_bytes``, or overlapping entries (Fifield-type bomb). The
entry is never inflated; only listing metadata is used.

Severity: high - meant to exhaust AV/sandbox/gateway resources; also how
compressed binary padding looks.

FP: low - zero-filled disk image backups.
"""

from __future__ import annotations

from malscope.checks.arc import _common as ac
from malscope.checks.arc import _patterns as pt
from malscope.checks.scr import _common as cm
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import ScoreCategory, Severity
from malscope.core.modelkeys import ARCHIVE
from malscope.core.models import Evidence


@check(
    id="ARC-005",
    slug="ARC.BOMB.COMPRESSION_RATIO",
    title="Zip bomb / excessive compression ratio",
    description=(
        "An entry declares an extreme compression ratio above the size threshold, the total "
        "declared size exceeds the unpacked-bytes limit, or entries overlap. Entries are not "
        "inflated. CL 4.12."
    ),
    recommendation=(
        "Do not extract; the container targets analysis infrastructure or hides padding."
    ),
    applies_to=("archive",),
    default_severity=Severity.HIGH,
    score_category=ScoreCategory.DELIVERY,
    # ANL-30: a bomb targets the analysis pipeline, not an endpoint DoS (T1499.004).
    attack=("T1027",),
    models=(ARCHIVE,),
    checklist_ref="4.12",
)
def arc_zip_bomb(ctx: CheckContext) -> CheckOutcome:
    """Ratio, total size and overlap checks on listing metadata."""
    listing = ctx.model(ARCHIVE)
    ratio_limit = ctx.limits.max_compression_ratio
    min_size = ctx.limits.compression_ratio_min_size
    evidence: list[Evidence] = []
    total = 0
    for e in ac.files(listing.entries):
        total += max(0, e.declared_size)
        if e.declared_size > min_size and e.compressed_size > 0:
            ratio = e.declared_size / e.compressed_size
            if ratio >= ratio_limit:
                evidence.append(
                    ac.entry_evidence(
                        e, listing.format, f"ratio={ratio:.0f}:1 declared={e.declared_size}"
                    )
                )
        elif e.declared_size > min_size and e.compressed_size == 0:
            evidence.append(
                ac.entry_evidence(e, listing.format, f"declared={e.declared_size} compressed=0")
            )
    if total > ctx.limits.max_total_unpacked_bytes:
        evidence.append(
            cm.metric_evidence(
                f"total_declared={total} limit={ctx.limits.max_total_unpacked_bytes}"
            )
        )
    if pt.OVERLAP_TAG in listing.anomalies:
        evidence.append(cm.field_evidence("anomaly", pt.OVERLAP_TAG))
    return cm.outcome(evidence, default=Severity.HIGH)
