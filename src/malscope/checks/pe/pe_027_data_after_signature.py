"""PE-027: Data appended outside the signature (catalog 8.3).

What: when a security directory exists: ``VirtualAddress + Size`` < file size
(data after the signature), or ``WIN_CERTIFICATE.dwLength`` differs from the
directory ``Size`` by more than 8 bytes (data hidden in the padding;
``PeModel.certificate_length``). Evidence: difference and offset.

Why: hides data without breaking the signature (CVE-2013-3900 class, CL 3.7).

Severity: medium.

FP: low-medium (installers that append tracking data later).
"""

from __future__ import annotations

from malscope.checks.gen._base import ev, finish
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import EvidenceForm, EvidenceKind, LocationKind, ScoreCategory, Severity
from malscope.core.modelkeys import PE


@check(
    id="PE-027",
    title="Data appended outside the Authenticode signature",
    description=(
        "Bytes follow the certificate table or hide in its padding, which keeps the "
        "signature valid while carrying extra data (CL 3.7)."
    ),
    recommendation="Extract the trailing bytes and analyse them; do not trust the signature alone.",
    applies_to=("pe_group",),
    default_severity=Severity.MEDIUM,
    score_category=ScoreCategory.SIGNATURE,
    attack=("T1027.009", "T1553.002"),
    models=(PE,),
    checklist_ref="3.7",
)
def pe_data_after_signature(ctx: CheckContext) -> CheckOutcome:
    """Hit on data after or inside the padding of the certificate table."""
    pe = ctx.model(PE)
    if not pe.is_signed or pe.security_dir_offset is None:
        return CheckOutcome.passed()
    end = pe.security_dir_offset + pe.security_dir_size
    evidence = []
    if end < ctx.data.size:
        evidence.append(
            ev(
                EvidenceForm.METRIC,
                f"{ctx.data.size - end} bytes after certificate table end 0x{end:x}",
                kind=EvidenceKind.STATIC_STRUCTURE,
                offset=end,
                loc=LocationKind.TRAILING_DATA,
            )
        )
    if pe.certificate_length is not None and pe.security_dir_size - pe.certificate_length > 8:
        evidence.append(
            ev(
                EvidenceForm.FIELD,
                (
                    f"WIN_CERTIFICATE.dwLength={pe.certificate_length} directory "
                    f"size={pe.security_dir_size}"
                ),
                offset=pe.security_dir_offset + pe.certificate_length,
            )
        )
    return finish(evidence)
