"""PE-040: Authenticode signature present (context) (catalog 8.3).

What: the security directory is populated. Signer/issuer common names come
from ``PeModel.signer_common_names``; when the analyzer did not provide them a
bounded scan of the certificate bytes reads strings after the ``commonName``
OID (``55 04 03``) - no ASN.1 validation. A SHA-256 of the certificate blob is
reported instead of a thumbprint (no X.509 parser in MVP). The evidence states
explicitly: *signature present, validity not verified*. Score effect in MVP is
0 (``11.3/signature/valid_unknown``).

Why: context for the AI ("signed"); a valid signature does not mean clean (CL 3.7).

Severity: info.

FP: not applicable.
"""

from __future__ import annotations

import hashlib

from malscope.checks.gen._base import ev, finish
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import EvidenceForm, ScoreCategory, Severity
from malscope.core.modelkeys import PE

_CN_OID = b"\x06\x03\x55\x04\x03"
_STRING_TAGS = {0x0C, 0x13, 0x16, 0x14}


def scan_common_names(blob: bytes, limit: int = 6) -> list[str]:
    """Strings following the commonName OID inside a DER blob (unvalidated)."""
    names: list[str] = []
    pos = blob.find(_CN_OID)
    while pos >= 0 and len(names) < limit:
        tag_at = pos + len(_CN_OID)
        if tag_at + 2 <= len(blob) and blob[tag_at] in _STRING_TAGS:
            length = blob[tag_at + 1]
            if length < 0x80:
                value = blob[tag_at + 2 : tag_at + 2 + length].decode("utf-8", "backslashreplace")
                if value and value not in names:
                    names.append(value)
        pos = blob.find(_CN_OID, pos + 1)
    return names


@check(
    id="PE-040",
    title="Authenticode signature present (not verified)",
    description=(
        "An Authenticode signature is embedded; its validity is not verified in this "
        "version and a signature alone does not make a file benign (CL 3.7)."
    ),
    recommendation="Verify the signature and signer reputation with a trusted tool.",
    applies_to=("pe_group",),
    default_severity=Severity.INFO,
    score_category=ScoreCategory.SIGNATURE,
    rule_ref="11.3/signature/valid_unknown",
    models=(PE,),
    checklist_ref="3.7",
)
def pe_signature_present(ctx: CheckContext) -> CheckOutcome:
    """Report signer names and blob hash; state that nothing was verified."""
    pe = ctx.model(PE)
    if not pe.is_signed or pe.security_dir_offset is None:
        return CheckOutcome.passed()
    blob = ctx.data.read(pe.security_dir_offset, min(pe.security_dir_size, 1 << 20))
    names = list(pe.signer_common_names) or scan_common_names(blob)
    evidence = [
        ev(
            EvidenceForm.FIELD,
            f"signature present, validity not verified; size={pe.security_dir_size} "
            f"blob_sha256={hashlib.sha256(blob).hexdigest()}",
            offset=pe.security_dir_offset,
        )
    ]
    evidence += [ev(EvidenceForm.FIELD, f"certificate commonName={n}") for n in names]
    return finish(evidence)
