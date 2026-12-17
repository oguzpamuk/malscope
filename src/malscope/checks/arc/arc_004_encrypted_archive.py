"""ARC-004: Encrypted archive (catalog 8.13, PRD FR-14).

What/why: ZIP entries with the encryption flag / AES extra field, 7z AES coder
or encrypted header, RAR5 file/archive encryption (as reported by the archive
listing). Encryption defeats gateway scanning; the password usually sits in
the mail body. If a configured password worked, the evidence says which one.

Severity: medium; high when an encrypted entry name has an ``EXEC_EXT``
extension (ZIP does not encrypt names).

FP: medium - confidential business documents.
"""

from __future__ import annotations

from malscope.checks.arc import _common as ac
from malscope.checks.scr import _common as cm
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import ScoreCategory, Severity
from malscope.core.modelkeys import ARCHIVE
from malscope.core.models import Evidence


@check(
    id="ARC-004",
    slug="ARC.ENCRYPTION.ARCHIVE",
    title="Encrypted archive",
    description=(
        "The archive (or some entries) is encrypted, preventing content inspection. Escalated "
        "when an encrypted entry has an executable extension. CL 4.12."
    ),
    recommendation="Look for the password in the delivery context; content may stay unanalysed.",
    applies_to=("zip", "rar", "7z"),
    default_severity=Severity.MEDIUM,
    score_category=ScoreCategory.DELIVERY,
    rule_ref="11.3/delivery/container_executable",
    attack=("T1027.013",),
    models=(ARCHIVE,),
    checklist_ref="4.12",
)
def arc_encrypted_archive(ctx: CheckContext) -> CheckOutcome:
    """Encrypted header/entries; executable encrypted entry escalates."""
    listing = ctx.model(ARCHIVE)
    evidence: list[Evidence] = []
    if listing.encrypted_header:
        evidence.append(cm.field_evidence("encrypted_header", "true"))
    exec_hit = False
    for e in ac.files(listing.entries):
        if e.encrypted:
            ex = cm.is_exec_name(e.name_display)
            exec_hit |= ex
            evidence.append(ac.entry_evidence(e, listing.format, "encrypted", raises=ex))
    if not evidence:
        return CheckOutcome.passed()
    used = sorted({c.extraction.password_used for c in ctx.children if c.extraction.password_used})
    if used:
        evidence.append(cm.field_evidence("password_from_list", used[0]))
    return cm.outcome(
        evidence,
        default=Severity.MEDIUM,
        severity=Severity.HIGH if exec_hit else None,
        reason="an encrypted entry has an executable extension" if exec_hit else None,
    )
