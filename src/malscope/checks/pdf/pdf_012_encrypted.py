"""PDF-012: Encrypted PDF (catalog 8.9).

What/why: ``/Encrypt`` in the trailer. If the empty user password works the
analyzer decrypts the streams (owner-password-only PDFs, copy restriction) and
the finding stays low. Dictionaries stay readable, so active-content names are
still visible even when streams are not.

Severity: low; medium when the PDF could not be decrypted and active content
names (``/JS``, ``/JavaScript``, ``/Launch``, ``/EmbeddedFile``) are present.

FP: medium.
"""

from __future__ import annotations

from malscope.checks.pdf import _common as fc
from malscope.checks.scr import _common as cm
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import ScoreCategory, Severity
from malscope.core.modelkeys import PDF

_ACTIVE = ("/JS", "/JavaScript", "/Launch", "/EmbeddedFile")


@check(
    id="PDF-012",
    slug="PDF.ENCRYPTION.DOCUMENT",
    title="Encrypted PDF",
    description=(
        "The PDF is encrypted. Escalated when it cannot be decrypted with the empty user "
        "password while active content is referenced. CL 4.8."
    ),
    recommendation="Obtain the password; dependent content checks may be skipped.",
    applies_to=("pdf",),
    default_severity=Severity.LOW,
    score_category=ScoreCategory.DELIVERY,
    attack=("T1027.013",),
    models=(PDF,),
    checklist_ref="4.8",
)
def pdf_encrypted(ctx: CheckContext) -> CheckOutcome:
    """Encryption; undecryptable + active names escalates."""
    pdf = ctx.model(PDF)
    if not pdf.encrypted:
        return CheckOutcome.passed()
    active = [a for a in _ACTIVE if fc.kc(pdf, a)]
    esc = not pdf.decrypted and bool(active)
    evidence = [
        cm.field_evidence("/Encrypt", "present"),
        cm.field_evidence("decrypted_with_empty_password", str(pdf.decrypted).lower()),
    ]
    if active:
        evidence.append(cm.metric_evidence("active_names=" + ",".join(active), raises=esc))
    return cm.outcome(
        evidence,
        default=Severity.LOW,
        severity=Severity.MEDIUM if esc else None,
        reason="encrypted content holds active content that cannot be inspected" if esc else None,
    )
