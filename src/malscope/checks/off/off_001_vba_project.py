"""OFF-001: VBA macro project present (catalog 8.7).

What/why: OLE2 ``VBA/`` storage or ``_VBA_PROJECT`` stream; OOXML
``vbaProject.bin`` part (``word/``, ``xl/``, ``ppt/``) or a ``vbaProject``
content type. Evidence: module names and count. Macros are not malicious per
se but are the main carrier of Office attacks. Works with the stdlib CFB/OVBA
backend (no ``requires``, team rule ADR-22).

Severity: medium.

FP: medium - corporate macro templates.
"""

from __future__ import annotations

from malscope.checks.off import _common as oc
from malscope.checks.scr import _common as cm
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import LocationKind, ScoreCategory, Severity
from malscope.core.filetypes import FileType
from malscope.core.models import Evidence, Location
from malscope.core.parsed import OleModel


@check(
    id="OFF-001",
    slug="OFF.VBA.PROJECT_PRESENT",
    title="VBA macro project present",
    description=(
        "The document contains a VBA project (OLE VBA storage / _VBA_PROJECT or OOXML "
        "vbaProject.bin). Macros are the main Office attack carrier. CL 4.6 A."
    ),
    recommendation="Review the VBA modules (vba_source children) and the OFF-002..006 results.",
    applies_to=("office",),
    default_severity=Severity.MEDIUM,
    score_category=ScoreCategory.CAPABILITY,
    # ANL-30: a macro's presence is not Office-startup persistence (T1137).
    attack=("T1059.005",),
    checklist_ref="4.6 A",
)
def off_vba_project(ctx: CheckContext) -> CheckOutcome:
    """Detect the VBA project container and list modules.

    An OOXML document whose ``vbaProject.bin`` was extracted passes: the OLE
    child reports the project itself, so the observation is counted once.
    """
    if ctx.real_type is FileType.OOXML and oc.has_vba_project_child(ctx):
        return CheckOutcome.passed()
    model = oc.office_model(ctx)
    evidence: list[Evidence] = []
    if isinstance(model, OleModel):
        paths = [
            s.path
            for s in model.streams
            if "_VBA_PROJECT" in s.path.upper()
            or s.path.upper().startswith("VBA/")
            or "/VBA/" in s.path.upper()
        ]
        if model.has_vba or paths:
            evidence.append(
                cm.field_evidence(
                    "ole.vba_storage",
                    paths[0] if paths else "has_vba",
                    location=Location(
                        kind=LocationKind.OLE_STREAM, path=paths[0] if paths else None
                    ),
                )
            )
    else:
        parts = [p for p in model.parts if p.lower().endswith("vbaproject.bin")]
        ctypes = [v for v in model.content_types.values() if "vbaproject" in v.lower()]
        if model.has_vba_project or parts or ctypes:
            evidence.append(
                cm.field_evidence(
                    "ooxml.vba_part",
                    parts[0] if parts else (ctypes[0] if ctypes else "has_vba_project"),
                    location=Location(
                        kind=LocationKind.OOXML_PART, path=parts[0] if parts else None
                    ),
                )
            )
    if not evidence:
        return CheckOutcome.passed()
    names = [m.name for m in model.vba_modules]
    evidence.append(
        cm.metric_evidence(
            f"modules={len(names)}" + (f" ({', '.join(names[:20])})" if names else "")
        )
    )
    return cm.outcome(evidence, default=Severity.MEDIUM)
