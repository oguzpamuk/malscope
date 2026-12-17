r"""OFF-014: Equation Editor object (catalog 8.7).

What/why: an OLE object with CLSID ``{0002CE02-...}`` (Equation.3) or
``{0002CE03-...}``, ProgID / ``\\objclass`` ``Equation``, ``Equation.2``,
``Equation.3``, or an ``Equation Native`` stream. Equation Editor was removed
from Office in 2018; today such objects practically only appear in
CVE-2017-11882 / CVE-2018-0802 exploitation (CL 11.2).

Severity: critical. Base selection (not a downgrade, catalog note): when
every found object is smaller than 32 bytes (empty/template object) the
finding is high.

One observation, one finding (catalog 8.7, ANL-11): an OLE object extracted
from an RTF ``\object`` whose root CLSID is Equation is reported once, by the
RTF (its object record carries objclass, CLSID and the full ``\objdata``
size); the extracted OLE child then passes. Objects only recognisable from
inside the OLE (``Equation Native`` stream, ProgID) stay on the child.

FP: very low - pre-2018 math documents.
"""

from __future__ import annotations

from malscope.checks.off import _common as oc
from malscope.checks.off import _patterns as pt
from malscope.checks.scr import _common as cm
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import LocationKind, ScoreCategory, Severity
from malscope.core.filetypes import FileType
from malscope.core.models import Location
from malscope.core.parsed import OleModel, OoxmlModel

_TINY = 32


def _office_objects(model: OleModel | OoxmlModel) -> list[tuple[str, int | None, Location]]:
    """Equation streams/storages (OLE) or ProgIDs (OOXML)."""
    found: list[tuple[str, int | None, Location]] = []
    if isinstance(model, OleModel):
        for s in model.streams:
            if (
                s.path.lower().rsplit("/", 1)[-1] == pt.EQUATION_STREAM
                or (s.clsid or "").lower() in pt.EQUATION_CLSIDS
            ):
                found.append(
                    (
                        f"{s.path} clsid={s.clsid}",
                        s.size,
                        Location(kind=LocationKind.OLE_STREAM, path=s.path),
                    )
                )
        return found
    for prog in model.ole_progids:
        if pt.EQUATION_PROGID.match(prog.strip()):
            found.append((f"ProgID={prog}", None, Location(kind=LocationKind.OOXML_PART)))
    return found


def _reported_by_rtf_parent(ctx: CheckContext, model: OleModel) -> bool:
    """True if this OLE object came from an RTF object the RTF level already reports."""
    record = ctx.node.extraction or ctx.artifact.extraction
    return (
        record is not None
        and record.extractor == RTF_OBJECT_EXTRACTOR
        and (model.root_clsid or "").lower() in pt.EQUATION_CLSIDS
    )


#: Extractor that turns RTF ``\objdata`` into OLE children.
RTF_OBJECT_EXTRACTOR = "rtf_objects"


@check(
    id="OFF-014",
    slug="OFF.OLE.EQUATION_EDITOR",
    title="Equation Editor OLE object",
    description=(
        "The document embeds an Equation Editor object (Equation.3 CLSID/ProgID or Equation "
        "Native stream), practically only seen in CVE-2017-11882/CVE-2018-0802 exploits. "
        "CL 4.6 D, 4.7."
    ),
    recommendation="Treat as exploit attempt; extract the object data for shellcode analysis.",
    applies_to=("office", "rtf"),
    default_severity=Severity.CRITICAL,
    score_category=ScoreCategory.CAPABILITY,
    rule_ref="11.3/capability/injection_shellcode",
    dedup_key="exploit_equation",
    attack=("T1203",),
    checklist_ref="4.6 D, 4.7",
)
def off_equation_editor(ctx: CheckContext) -> CheckOutcome:
    """Find Equation objects; all objects tiny -> high (base selection)."""
    found: list[tuple[str, int | None, Location]] = []
    if ctx.real_type is FileType.RTF:
        for o in oc.rtf_model(ctx).objects:
            names = (o.objclass or "", o.class_name or "")
            if (
                any(pt.EQUATION_PROGID.match(n.strip()) for n in names)
                or (o.clsid or "").lower() in pt.EQUATION_CLSIDS
            ):
                found.append(
                    (
                        f"objclass={o.objclass} clsid={o.clsid}",
                        o.data_size,
                        Location(kind=LocationKind.RTF_OBJECT, offset=o.offset),
                    )
                )
    else:
        model = oc.office_model(ctx)
        if isinstance(model, OleModel) and _reported_by_rtf_parent(ctx, model):
            return CheckOutcome.passed()
        found = _office_objects(model)
    if not found:
        return CheckOutcome.passed()
    tiny = all(size is not None and size < _TINY for _, size, _l in found)
    evidence = [
        cm.field_evidence("equation_object", f"{d} size={s}", location=loc) for d, s, loc in found
    ]
    return cm.outcome(
        evidence,
        default=Severity.CRITICAL,
        severity=Severity.HIGH if tiny else None,
        reason=(
            "only empty/template Equation objects (< 32 bytes), base selection" if tiny else None
        ),
    )
