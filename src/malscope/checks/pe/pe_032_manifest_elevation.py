"""PE-032: Manifest requests elevation or hints at UAC bypass (catalog 8.3).

What: the ``RT_MANIFEST`` text (``PeModel.manifest``) is matched with bounded
regexes (no XML parser needed, no DTD risk): ``requestedExecutionLevel
level="requireAdministrator"|"highestAvailable"`` -> low;
``<autoElevate>true</autoElevate>`` in an unsigned file -> medium (meaningful
only for Microsoft-signed binaries, an imitation attempt otherwise);
``uiAccess="true"`` -> medium.

Why: privilege elevation intent; installers often require admin, hence low
(CL 4.1).

Severity: low; medium for unsigned ``autoElevate`` or ``uiAccess``.

FP: high (low).
"""

from __future__ import annotations

from malscope.checks.gen._base import ev, finish
from malscope.checks.gen._regex import register
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import EvidenceForm, ScoreCategory, Severity
from malscope.core.modelkeys import PE

LEVEL = register(
    "PE_MANIFEST_LEVEL_01",
    r"requestedExecutionLevel[^>]{0,200}?level\s{0,4}=\s{0,4}[\"'](requireAdministrator|highestAvailable)[\"']",
    max_len=260,
)
AUTO_ELEVATE = register(
    "PE_MANIFEST_AUTOELEVATE_01", r"<autoElevate>\s{0,8}true\s{0,8}</autoElevate>", max_len=48
)
UI_ACCESS = register(
    "PE_MANIFEST_UIACCESS_01", r"uiAccess\s{0,4}=\s{0,4}[\"']true[\"']", max_len=24
)


@check(
    id="PE-032",
    title="Manifest requests elevation or UI access",
    description=(
        "The application manifest requests administrator rights, auto-elevation or UI "
        "access, which can indicate privilege escalation or UAC bypass intent (CL 4.1)."
    ),
    recommendation="Verify the publisher; autoElevate outside Microsoft binaries is suspicious.",
    applies_to=("pe_exe",),
    default_severity=Severity.LOW,
    score_category=ScoreCategory.CAPABILITY,
    attack=("T1548.002",),
    models=(PE,),
    checklist_ref="4.1",
)
def pe_manifest_elevation(ctx: CheckContext) -> CheckOutcome:
    """Hit on elevation requests; escalate on unsigned autoElevate or uiAccess."""
    pe = ctx.model(PE)
    manifest = (pe.manifest or "")[:65536]
    evidence = []
    escalate = False
    m = LEVEL.search(manifest)
    if m:
        evidence.append(
            ev(EvidenceForm.FIELD, f"requestedExecutionLevel={m.group(1)}", pattern_id=LEVEL.id)
        )
    if AUTO_ELEVATE.search(manifest):
        raises = not pe.is_signed
        escalate |= raises
        evidence.append(
            ev(EvidenceForm.FIELD, f"autoElevate=true signed={pe.is_signed}", raises=raises)
        )
    if UI_ACCESS.search(manifest):
        escalate = True
        evidence.append(ev(EvidenceForm.FIELD, "uiAccess=true", raises=True))
    return finish(
        evidence,
        severity=Severity.MEDIUM if escalate else None,
        reason="unsigned autoElevate or uiAccess in manifest" if escalate else None,
    )
