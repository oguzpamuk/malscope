"""SCR-002: PowerShell -EncodedCommand (catalog 8.12).

What/why: ``powershell -enc <base64>`` hides the real command; it is almost
standard in attack chains. The argument is decoded (base64 -> UTF-16LE, pure
data transform) and the first 240 characters are reported; the pipeline also
emits the decoded text as a ``ps1`` child.

Severity: high - strong concealment indicator in a script or command line.

FP: low-medium - some management tools use encoded commands.
"""

from __future__ import annotations

from malscope.checks.scr import _common as cm
from malscope.checks.scr import _patterns as pt
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import EvidenceForm, EvidenceKind, ScoreCategory, Severity
from malscope.core.modelkeys import SCRIPT
from malscope.core.models import Evidence


@check(
    id="SCR-002",
    slug="SCR.POWERSHELL.ENCODED_COMMAND",
    title="PowerShell EncodedCommand",
    description=(
        "A PowerShell invocation passes a base64 -EncodedCommand argument, hiding the "
        "command from casual inspection. The argument is decoded (UTF-16LE) for review. CL 4.5."
    ),
    recommendation="Review the decoded command (ps1 child) and the checks raised on it.",
    # "text": short scripts below the language threshold (ANL-03).
    applies_to=("script_real", "cmdline", "text"),
    default_severity=Severity.HIGH,
    score_category=ScoreCategory.CAPABILITY,
    rule_ref="11.3/capability/layered_obfuscation",
    dedup_key="obfuscation",
    suppresses=("STR-012",),
    attack=("T1059.001", "T1027.010"),
    models=(SCRIPT,),
    checklist_ref="4.5",
)
def scr_ps_encoded_command(ctx: CheckContext) -> CheckOutcome:
    """Report every ``-enc`` argument and its decoded text."""
    matches, raw = cm.scan_script(ctx, {"SCR_PS_ENC": pt.ENCODED_COMMAND})
    evidence: list[Evidence] = []
    for m in cm.dedupe(matches):
        evidence.append(cm.match_evidence(ctx, m, raw))
        found = pt.ENCODED_COMMAND.search(m.value)
        decoded = cm.b64_utf16(found.group("b64")) if found else None
        if decoded is not None:
            evidence.append(
                Evidence(
                    form=EvidenceForm.STRING,
                    value="decoded: " + decoded[:240],
                    kind=EvidenceKind.DECODED_STRING,
                    location=evidence[-1].location,
                )
            )
    return cm.outcome(evidence, default=Severity.HIGH, patterns_evaluated=1)
