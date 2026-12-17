"""OFF-016: Encrypted Office document (catalog 8.7).

What/why: OLE2 ``EncryptionInfo`` + ``EncryptedPackage`` streams (encrypted
OOXML container), BIFF ``FILEPASS`` or Word FIB ``fEncrypted`` (reported as
``OleModel.is_encrypted``). Encryption bypasses gateway scanning.

Severity: medium; high when the document opened with the default
``VelvetSweatshop`` password (opens without a prompt, so encryption only
serves evasion).

FP: medium - confidential business documents.
"""

from __future__ import annotations

from malscope.checks.off import _common as oc
from malscope.checks.scr import _common as cm
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import ScoreCategory, Severity
from malscope.core.models import Evidence
from malscope.core.parsed import OleModel

_VELVET = "velvetsweatshop"


@check(
    id="OFF-016",
    slug="OFF.ENCRYPTION.DOCUMENT",
    title="Encrypted Office document",
    description=(
        "The Office document is encrypted, preventing content inspection. Escalated when it "
        "decrypts with the default VelvetSweatshop password. CL 4.6 A."
    ),
    recommendation="Find the password in the delivery context; content checks may be skipped.",
    applies_to=("office",),
    default_severity=Severity.MEDIUM,
    score_category=ScoreCategory.DELIVERY,
    rule_ref="11.3/delivery/container_executable",
    attack=("T1027.013",),
    checklist_ref="4.6 A",
)
def off_encrypted_document(ctx: CheckContext) -> CheckOutcome:
    """Encryption markers; VelvetSweatshop escalates."""
    model = oc.office_model(ctx, allow_encrypted=True)
    if not isinstance(model, OleModel):
        return CheckOutcome.passed()
    names = {s.path.rsplit("/", 1)[-1].lower() for s in model.streams}
    container = {"encryptioninfo", "encryptedpackage"} <= names
    if not (model.is_encrypted or container):
        return CheckOutcome.passed()
    evidence: list[Evidence] = []
    if container:
        evidence.append(cm.field_evidence("streams", "EncryptionInfo+EncryptedPackage"))
    if model.is_encrypted:
        evidence.append(cm.field_evidence("is_encrypted", "true"))
    velvet = (model.decrypted_with or "").lower() == _VELVET
    if model.decrypted_with:
        evidence.append(cm.field_evidence("decrypted_with", model.decrypted_with, raises=velvet))
    return cm.outcome(
        evidence,
        default=Severity.MEDIUM,
        severity=Severity.HIGH if velvet else None,
        reason="decrypts with the default VelvetSweatshop password" if velvet else None,
    )
