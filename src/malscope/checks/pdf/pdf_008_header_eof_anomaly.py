"""PDF-008: Data before header / multiple versions / multiple %%EOF (catalog 8.9).

What/why: (a) ``%PDF-`` at offset > 0 (<= 1024); (b) >= 4 ``%%EOF`` markers
(more than 2 incremental updates) unless ``/ByteRange`` (signatures) exists;
(c) >= 1 KB after the last ``%%EOF`` (GEN-008 is suppressed for that evidence).
Parser differences and content added via incremental updates.

Severity: low; medium when the data before the header is a known magic (MZ,
PK, HTML).

FP: medium - signed PDFs (handled via /ByteRange).
"""

from __future__ import annotations

from malscope.checks.pdf import _common as fc
from malscope.checks.pdf import _patterns as pt
from malscope.checks.scr import _common as cm
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import EvidenceForm, EvidenceKind, LocationKind, ScoreCategory, Severity
from malscope.core.modelkeys import PDF
from malscope.core.models import Evidence, Location


@check(
    id="PDF-008",
    slug="PDF.STRUCTURE.HEADER_EOF",
    title="PDF header offset / multiple %%EOF / trailing data",
    description=(
        "The PDF has data before its header, many incremental updates (%%EOF markers) "
        "without signatures, or data after the last %%EOF. Escalated when the prepended data "
        "is a known file format. CL 4.8."
    ),
    recommendation="Analyse each revision and any prepended/appended data separately.",
    applies_to=("pdf",),
    default_severity=Severity.LOW,
    score_category=ScoreCategory.STRUCTURE,
    suppresses=("GEN-008",),
    attack=("T1027",),
    models=(PDF,),
    checklist_ref="4.8",
    params={"min_eof": 4, "min_trailing": 1024},
)
def pdf_header_eof_anomaly(ctx: CheckContext) -> CheckOutcome:
    """Header offset, EOF count and trailing bytes."""
    pdf = ctx.model(PDF)
    evidence: list[Evidence] = []
    magic = None
    if 0 < pdf.header_offset <= 1024:
        head = ctx.data.head(min(pdf.header_offset, 16)).lower()
        magic = next((n for mg, n in pt.KNOWN_PREFIX_MAGICS if head.startswith(mg.lower())), None)
        evidence.append(
            cm.field_evidence(
                "header_offset",
                f"{pdf.header_offset}" + (f" prefix={magic}" if magic else ""),
                location=Location(kind=LocationKind.OFFSET, offset=0, length=pdf.header_offset),
                raises=magic is not None,
            )
        )
    if pdf.eof_count >= ctx.param("min_eof", 4) and not fc.kc(pdf, "/ByteRange"):
        evidence.append(cm.metric_evidence(f"%%EOF markers={pdf.eof_count}"))
    if pdf.bytes_after_last_eof >= ctx.param("min_trailing", 1024):
        evidence.append(
            Evidence(
                form=EvidenceForm.METRIC,
                value=f"bytes_after_last_eof={pdf.bytes_after_last_eof}",
                kind=EvidenceKind.STATIC_STRUCTURE,
                location=Location(
                    kind=LocationKind.TRAILING_DATA,
                    offset=ctx.artifact.size - pdf.bytes_after_last_eof,
                    length=pdf.bytes_after_last_eof,
                ),
            )
        )
    return cm.outcome(
        evidence,
        default=Severity.LOW,
        severity=Severity.MEDIUM if magic else None,
        reason=f"data before the PDF header is a {magic} file" if magic else None,
    )
