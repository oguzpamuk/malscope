"""ARC-009: ZIP structure anomaly - LFH/CD mismatch, concatenation, prepend (catalog 8.13).

What/why: anomalies reported by the archive analyzer: more than one valid
EOCD (``concatenated_zip``/``multiple_eocd``), local headers absent from or
inconsistent with the central directory (``lfh_cd_mismatch``,
``lfh_only_entries``), data before the first LFH that is neither a known magic
nor an SFX stub (``prepended_data``; ignored when an installer/SFX feature is
detected). Different unpackers show different content (parser differential).

Severity: medium; high when an entry visible only through the anomaly has an
executable extension.

FP: low-medium - SFX archives, self-updating JARs.
"""

from __future__ import annotations

from malscope.checks.arc import _patterns as pt
from malscope.checks.scr import _common as cm
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import ScoreCategory, Severity
from malscope.core.modelkeys import ARCHIVE


@check(
    id="ARC-009",
    slug="ARC.ZIP.STRUCTURE_ANOMALY",
    title="ZIP structure anomaly (LFH/CD mismatch, concatenation, prepend)",
    description=(
        "The ZIP structure is inconsistent (several end-of-central-directory records, local "
        "headers not in the central directory, unexplained prepended data), so different "
        "tools show different content. CL 4.12, 9.1."
    ),
    recommendation="List entries with several tools; analyse the hidden entries (children).",
    applies_to=("zip", "ooxml", "jar", "apk"),
    default_severity=Severity.MEDIUM,
    score_category=ScoreCategory.STRUCTURE,
    dedup_key="archive_exploit",
    attack=("T1027",),
    models=(ARCHIVE,),
    checklist_ref="4.12, 9.1",
)
def arc_zip_structure(ctx: CheckContext) -> CheckOutcome:
    """Report analyzer anomaly tags; executable hidden entry escalates."""
    listing = ctx.model(ARCHIVE)
    tags = sorted(t for t in listing.anomalies if t in pt.ZIP_ANOMALY_TAGS)
    if ctx.features.installer and "prepended_data" in tags:
        tags.remove("prepended_data")
    if not tags:
        return CheckOutcome.passed()
    evidence = [cm.field_evidence("anomaly", t) for t in tags]
    exec_hidden = [n for n in listing.anomaly_entries if cm.is_exec_name(n)]
    evidence += [
        cm.field_evidence("anomaly_entry", n, raises=n in exec_hidden)
        for n in listing.anomaly_entries[:15]
    ]
    return cm.outcome(
        evidence,
        default=Severity.MEDIUM,
        severity=Severity.HIGH if exec_hidden else None,
        reason="an entry visible only through the anomaly is executable" if exec_hidden else None,
    )
