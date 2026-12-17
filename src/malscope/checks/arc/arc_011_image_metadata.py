"""ARC-011: Disk image builder and metadata (context) (catalog 8.13).

What/why: Primary Volume Descriptor fields (volume label, system id,
application id such as IMGBURN/MKISOFS/OSCDIMG/POWERISO/PYCDLIB/GENISOIMAGE,
creation date) cluster images from the same builder. A filesystem-view
mismatch tag (ISO9660 vs Joliet/UDF) is added as evidence.

Severity: info - context only.

FP: not applicable. Hit only when volume metadata exists.
"""

from __future__ import annotations

from malscope.checks.arc import _patterns as pt
from malscope.checks.scr import _common as cm
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import ScoreCategory, Severity
from malscope.core.modelkeys import ARCHIVE


@check(
    id="ARC-011",
    slug="ARC.META.IMAGE_BUILDER",
    title="Disk image builder and volume metadata",
    description=(
        "Reports volume label, system/application id (image builder) and creation date of "
        "the disk image, plus any filesystem-view mismatch, as clustering context. CL 4.11."
    ),
    recommendation="Use the builder and volume label to cluster related images.",
    applies_to=("iso", "img"),
    default_severity=Severity.INFO,
    score_category=ScoreCategory.META,
    models=(ARCHIVE,),
    checklist_ref="4.11",
)
def arc_image_metadata(ctx: CheckContext) -> CheckOutcome:
    """Report non-empty volume descriptor fields."""
    listing = ctx.model(ARCHIVE)
    evidence = [
        cm.field_evidence(f"volume.{k}", v)
        for k, v in sorted(listing.volume_info.items())
        if v.strip()
    ]
    if not evidence:
        return CheckOutcome.passed()
    app = " ".join(listing.volume_info.get(k, "") for k in ("application_id", "system_id")).upper()
    builder = next((b for b in pt.IMAGE_BUILDERS if b in app), None)
    if builder:
        evidence.append(cm.field_evidence("builder", builder))
    if pt.FS_VIEW_MISMATCH_TAG in listing.anomalies:
        evidence.append(cm.field_evidence("anomaly", "multiple filesystem views disagree"))
    return cm.outcome(evidence, default=Severity.INFO)
