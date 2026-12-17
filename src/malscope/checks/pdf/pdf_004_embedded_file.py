"""PDF-004: Embedded file (catalog 8.9).

What/why: ``/EmbeddedFile`` streams and ``/Filespec`` ``/F``/``/UF`` names; the
content is extracted as a child. PDF/A XML invoice attachments
(``factur-x.xml``, ``ZUGFeRD-invoice.xml``) stay low.

Severity: low; high when the declared name is in ``EXEC_EXT`` or a child's
real type is in ``EXEC_TYPES``.

FP: medium - e-invoice attachments, portfolio PDFs.
"""

from __future__ import annotations

from malscope.checks.pdf import _patterns as pt
from malscope.checks.scr import _common as cm
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import LocationKind, ScoreCategory, Severity
from malscope.core.filetypes import EXEC_TYPES
from malscope.core.modelkeys import PDF
from malscope.core.models import Evidence, Location


@check(
    id="PDF-004",
    slug="PDF.CONTENT.EMBEDDED_FILE",
    title="Embedded file in PDF",
    description=(
        "The PDF carries embedded files. Escalated when a file name or the extracted content "
        "is executable. CL 4.8."
    ),
    recommendation="Analyse the embedded file child.",
    applies_to=("pdf",),
    default_severity=Severity.LOW,
    score_category=ScoreCategory.DELIVERY,
    rule_ref="11.3/delivery/container_executable",
    dedup_key="embedded_exec",
    attack=("T1027.009",),
    models=(PDF,),
    checklist_ref="4.8",
)
def pdf_embedded_file(ctx: CheckContext) -> CheckOutcome:
    """Embedded file names and executable children."""
    pdf = ctx.model(PDF)
    evidence: list[Evidence] = []
    high = False
    for name, obj_id in pdf.embedded_files:
        ex = cm.is_exec_name(name) and name.lower() not in pt.PDFA_ATTACHMENTS
        high |= ex
        evidence.append(
            cm.field_evidence(
                "EmbeddedFile",
                name,
                location=Location(kind=LocationKind.PDF_OBJECT, object_id=obj_id),
                raises=ex,
            )
        )
    if not evidence:
        return CheckOutcome.passed()
    for child in ctx.children:
        if child.real_type in EXEC_TYPES:
            high = True
            evidence.append(cm.child_evidence(child, raises=True))
    return cm.outcome(
        evidence,
        default=Severity.LOW,
        severity=Severity.HIGH if high else None,
        reason="embedded file name or content is executable" if high else None,
    )
