r"""OFF-013: Embedded OLE Package / Ole10Native (executable content) (catalog 8.7).

What/why: OLE2 ``\\x01Ole10Native`` package objects (file name, source and
temp path, size), OOXML ``*/embeddings/*`` parts, RTF ``Package`` objects. The
content is emitted as a child; its real type drives escalation. Embedding an
executable relies on double-click social engineering.

Severity: medium; high when the embedded file name extension is in
``EXEC_EXT`` or the child real type is in ``EXEC_TYPES``.

FP: medium - embedded PDF/Excel objects are normal (stay medium).
"""

from __future__ import annotations

from malscope.checks.off import _common as oc
from malscope.checks.scr import _common as cm
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import LocationKind, ScoreCategory, Severity
from malscope.core.filetypes import EXEC_TYPES, FileType
from malscope.core.models import Evidence, Location
from malscope.core.parsed import OleModel


def _rtf_packages(ctx: CheckContext) -> list[Evidence]:
    out = []
    for o in oc.rtf_model(ctx).objects:
        if (o.objclass or o.class_name or "").lower().startswith("package") or o.native_filename:
            out.append(
                cm.field_evidence(
                    "rtf.package",
                    f"filename={o.native_filename!r} size={o.data_size}",
                    location=Location(kind=LocationKind.RTF_OBJECT, offset=o.offset),
                    raises=cm.is_exec_name(o.native_filename or ""),
                )
            )
    return out


def _office_packages(ctx: CheckContext) -> list[Evidence]:
    model = oc.office_model(ctx)
    if not isinstance(model, OleModel):
        return [
            cm.field_evidence(
                "embedding", part, location=Location(kind=LocationKind.OOXML_PART, path=part)
            )
            for part in model.parts
            if "/embeddings/" in part.lower()
        ]
    return [
        cm.field_evidence(
            "Ole10Native",
            (
                f"filename={n.filename!r} source={n.source_path!r} "
                f"temp={n.temp_path!r} size={n.size}"
            ),
            location=Location(kind=LocationKind.OLE_STREAM, path=n.stream_path),
            raises=cm.is_exec_name(n.filename or ""),
        )
        for n in model.native_objects
    ]


@check(
    id="OFF-013",
    slug="OFF.OLE.EMBEDDED_PACKAGE",
    title="Embedded OLE package object",
    description=(
        "The document embeds a package/OLE object. Escalated when the embedded file name or "
        "the extracted content is executable. CL 4.6 D."
    ),
    recommendation="Analyse the embedded child; check the lure text asking to double-click it.",
    applies_to=("office", "rtf"),
    default_severity=Severity.MEDIUM,
    score_category=ScoreCategory.DELIVERY,
    rule_ref="11.3/delivery/container_executable",
    dedup_key="embedded_exec",
    attack=("T1027.009", "T1204.002"),
    checklist_ref="4.6 D",
)
def off_embedded_package(ctx: CheckContext) -> CheckOutcome:
    """Package objects and embedding children; executables escalate."""
    evidence = _rtf_packages(ctx) if ctx.real_type is FileType.RTF else _office_packages(ctx)
    high = any(e.raises_severity for e in evidence)
    if not evidence:
        return CheckOutcome.passed()
    for child in ctx.children:
        if child.real_type in EXEC_TYPES:
            high = True
            evidence.append(cm.child_evidence(child, raises=True))
    return cm.outcome(
        evidence,
        default=Severity.MEDIUM,
        severity=Severity.HIGH if high else None,
        reason="embedded file name or content is executable" if high else None,
    )
