r"""RTF-001: Embedded OLE object (catalog 8.8).

What/why: ``\\object`` + ``\\objdata`` groups are counted; ``\\objclass`` and
``\\objupdate`` (loads without user interaction) go into the evidence. Each
object is decoded into a child by the pipeline. Embedded objects are the main
exploited mechanism of RTF.

Severity: medium.

FP: medium - RTFs with embedded spreadsheets or pictures.
"""

from __future__ import annotations

from malscope.checks.scr import _common as cm
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import LocationKind, ScoreCategory, Severity
from malscope.core.modelkeys import RTF
from malscope.core.models import Location


@check(
    id="RTF-001",
    slug="RTF.OBJECT.EMBEDDED",
    title="Embedded OLE object in RTF",
    description=(
        "The RTF embeds OLE objects (\\object/\\objdata); \\objupdate makes them load without "
        "user interaction. CL 4.7."
    ),
    recommendation="Analyse each object child (class, CLSID, payload).",
    applies_to=("rtf",),
    default_severity=Severity.MEDIUM,
    score_category=ScoreCategory.DELIVERY,
    dedup_key="embedded_exec",
    attack=("T1027.009",),
    models=(RTF,),
    checklist_ref="4.7",
)
def rtf_embedded_object(ctx: CheckContext) -> CheckOutcome:
    """One evidence item per object."""
    rtf = ctx.model(RTF)
    evidence = [
        cm.field_evidence(
            "object",
            f"objclass={o.objclass!r} objupdate={o.objupdate} data_size={o.data_size}",
            location=Location(kind=LocationKind.RTF_OBJECT, offset=o.offset),
        )
        for o in rtf.objects
    ]
    auto = any(o.objupdate for o in rtf.objects)
    return cm.outcome(
        evidence,
        default=Severity.MEDIUM,
        detail="\\objupdate: the object loads without user interaction." if auto else None,
    )
