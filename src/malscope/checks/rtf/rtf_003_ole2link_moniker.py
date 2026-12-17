r"""RTF-003: OLE2Link / URL moniker object (catalog 8.8).

What/why: object ``ClassName`` ``OLE2Link``, a URL moniker CLSID
``{79EAC9E0-BAF9-11CE-8C82-00AA004BA90B}`` in object data, a File moniker
``{00000303-...}`` together with an ``http`` URL, or ``\\objautlink``. On the
Office side, link monikers reported by the OLE model. CVE-2017-0199 class:
a remote HTA/template loads when the document opens.

Severity: critical - known exploit structure.

FP: very low.
"""

from __future__ import annotations

from malscope.checks.off import _common as oc
from malscope.checks.rtf import _patterns as pt
from malscope.checks.scr import _common as cm
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import LocationKind, ScoreCategory, Severity
from malscope.core.filetypes import FileType
from malscope.core.models import Evidence, Location
from malscope.core.parsed import OleModel


@check(
    id="RTF-003",
    slug="RTF.OBJECT.OLE2LINK_MONIKER",
    title="OLE2Link / URL moniker object",
    description=(
        "An embedded link object (OLE2Link, URL moniker, file moniker with http URL, "
        "\\objautlink) fetches remote content when the document opens (CVE-2017-0199 class). "
        "CL 4.7."
    ),
    recommendation="Treat as exploit attempt; collect and block the moniker URL.",
    applies_to=("rtf", "office"),
    default_severity=Severity.CRITICAL,
    score_category=ScoreCategory.CAPABILITY,
    rule_ref="11.3/capability/autoexec_doc",
    dedup_key="remote_content",
    attack=("T1203", "T1221"),
    checklist_ref="4.7",
)
def rtf_ole2link_moniker(ctx: CheckContext) -> CheckOutcome:
    """Link objects and monikers."""
    evidence: list[Evidence] = []
    if ctx.real_type is FileType.RTF:
        for o in oc.rtf_model(ctx).objects:
            loc = Location(kind=LocationKind.RTF_OBJECT, offset=o.offset)
            mons = {m.lower() for m in o.moniker_clsids}
            http = [u for u in o.urls if u.lower().startswith(("http://", "https://"))]
            reasons = []
            if (o.class_name or o.objclass or "").strip().lower() in pt.OLE2LINK_CLASSES:
                reasons.append("ClassName=OLE2Link")
            if pt.URL_MONIKER in mons:
                reasons.append("URL moniker")
            if pt.FILE_MONIKER in mons and http:
                reasons.append("file moniker + http URL")
            if o.autolink:
                reasons.append("\\objautlink")
            if reasons:
                evidence.append(
                    cm.field_evidence(
                        "object",
                        "; ".join(reasons) + (f" url={http[0]}" if http else ""),
                        location=loc,
                    )
                )
    else:
        model = oc.office_model(ctx)
        if isinstance(model, OleModel):
            evidence += [
                cm.field_evidence("moniker", f"{clsid} url={url}")
                for clsid, url in model.moniker_urls
            ]
    return cm.outcome(evidence, default=Severity.CRITICAL)
