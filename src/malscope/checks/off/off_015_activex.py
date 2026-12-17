r"""OFF-015: ActiveX controls (catalog 8.7).

What/why: OOXML ``activeX/activeX*.xml|.bin`` parts and their ``classid``;
OLE2 ``ObjectPool`` storages with ``\\x03OCXNAME`` / known control CLSIDs
(InkPicture, Frame, MultiPage, WebBrowser, Shell.Explorer). ActiveX events let
macros run without AutoOpen.

Severity: low; medium when the same document's VBA has ``*_Layout`` /
``*_Painted`` event procedures (ActiveX auto-exec).

FP: medium - form-based corporate documents.
"""

from __future__ import annotations

from malscope.checks.off import _common as oc
from malscope.checks.off import _patterns as pt
from malscope.checks.scr import _common as cm
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import LocationKind, ScoreCategory, Severity
from malscope.core.models import Evidence, Location
from malscope.core.parsed import OleModel


@check(
    id="OFF-015",
    slug="OFF.ACTIVEX.CONTROLS",
    title="ActiveX controls in document",
    description=(
        "The document carries ActiveX controls. Escalated when its VBA defines ActiveX "
        "auto-exec events (_Layout/_Painted). CL 4.6 D."
    ),
    recommendation="Check the control CLSIDs and the VBA event handlers bound to them.",
    applies_to=("office",),
    default_severity=Severity.LOW,
    score_category=ScoreCategory.CAPABILITY,
    attack=("T1204.002",),
    checklist_ref="4.6 D",
)
def off_activex(ctx: CheckContext) -> CheckOutcome:
    """ActiveX parts/streams; VBA ActiveX events escalate."""
    model = oc.office_model(ctx)
    evidence: list[Evidence] = []
    if isinstance(model, OleModel):
        for s in model.streams:
            up = s.path.upper()
            clsid = (s.clsid or "").lower()
            if ("OBJECTPOOL" in up and "OCXNAME" in up) or clsid in pt.ACTIVEX_CLSIDS:
                evidence.append(
                    cm.field_evidence(
                        "activex",
                        f"{s.path} clsid={s.clsid} ({pt.ACTIVEX_CLSIDS.get(clsid, '?')})",
                        location=Location(kind=LocationKind.OLE_STREAM, path=s.path),
                    )
                )
    else:
        for part in model.parts:
            if pt.ACTIVEX_PART.search(part):
                evidence.append(
                    cm.field_evidence(
                        "activex_part",
                        part,
                        location=Location(kind=LocationKind.OOXML_PART, path=part),
                    )
                )
        for clsid in model.activex_clsids:
            evidence.append(
                cm.field_evidence(
                    "classid", f"{clsid} ({pt.ACTIVEX_CLSIDS.get(clsid.lower(), '?')})"
                )
            )
    if not evidence:
        return CheckOutcome.passed()
    events = [
        m for mod in model.vba_modules for m in pt.ACTIVEX_EVENTS.finditer(cm.bounded(mod.code))
    ]
    if events:
        evidence.append(cm.field_evidence("vba_event", events[0].group(0).strip(), raises=True))
    return cm.outcome(
        evidence,
        default=Severity.LOW,
        severity=Severity.MEDIUM if events else None,
        reason="VBA defines ActiveX auto-exec events" if events else None,
    )
