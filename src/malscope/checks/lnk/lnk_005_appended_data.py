"""LNK-005: Data appended after the LNK structures (catalog 8.11).

What/why: the parsed structures (header, IDList, LinkInfo, StringData,
ExtraData, terminal block) end at ``structure_size``; >= 64 more bytes in the
file mean appended data, which the pipeline emits as a child. Self-carving
LNKs are a common APT technique.

Severity: medium; high when the appended data is a recognised format (PE,
ZIP, CAB, RAR, 7z, gzip, script) or the arguments read the LNK itself
(``findstr``, ``Get-Content -Tail``, ``type``, ``.lnk`` + ``Seek``/``ReadAllBytes``).

FP: low.
"""

from __future__ import annotations

from malscope.checks.lnk import _patterns as pt
from malscope.checks.scr import _common as cm
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import EvidenceForm, EvidenceKind, LocationKind, ScoreCategory, Severity
from malscope.core.filetypes import FileType
from malscope.core.modelkeys import LNK
from malscope.core.models import Evidence, Location


@check(
    id="LNK-005",
    slug="LNK.STRUCTURE.APPENDED_DATA",
    title="Data appended to the shortcut file",
    description=(
        "The file continues past the parsed shortcut structures. Escalated when the appended "
        "data is a known format or the arguments read the shortcut itself. CL 4.10."
    ),
    recommendation="Analyse the appended-data child; check the command line for carving logic.",
    applies_to=("lnk",),
    default_severity=Severity.MEDIUM,
    score_category=ScoreCategory.STRUCTURE,
    rule_ref="11.3/structure/high_entropy_stub",
    dedup_key="embedded_exec",
    suppresses=("GEN-008",),
    attack=("T1027.009",),
    models=(LNK,),
    checklist_ref="4.10",
    params={"min_appended": 64},
)
def lnk_appended_data(ctx: CheckContext) -> CheckOutcome:
    """Compare structure size with file size; grade the appended bytes."""
    lnk = ctx.model(LNK)
    extra = ctx.artifact.size - lnk.structure_size
    if lnk.structure_size <= 0 or extra < ctx.param("min_appended", 64):
        return CheckOutcome.passed()
    head = ctx.data.read(lnk.structure_size, 16)
    fmt = next((name for magic, name in pt.APPENDED_MAGICS if head.startswith(magic)), None)
    if fmt is None:
        fmt = next(
            (
                c.real_type.value
                for c in ctx.children
                if c.extraction.location.kind is LocationKind.TRAILING_DATA
                and c.real_type not in (FileType.UNKNOWN, FileType.TEXT)
            ),
            None,
        )
    self_read = pt.SELF_READ.search((lnk.arguments or "")[:65536])
    evidence = [
        Evidence(
            form=EvidenceForm.METRIC,
            value=(
                f"structure_size={lnk.structure_size} "
                f"file_size={ctx.artifact.size} appended={extra}"
            ),
            kind=EvidenceKind.STATIC_STRUCTURE,
            location=Location(
                kind=LocationKind.TRAILING_DATA, offset=lnk.structure_size, length=extra
            ),
            raises_severity=fmt is not None,
        )
    ]
    if fmt:
        evidence.append(cm.field_evidence("appended_format", fmt, raises=True))
    if self_read:
        evidence.append(
            cm.field_evidence(
                "LNK.COMMAND_LINE_ARGUMENTS(self-read)", self_read.group(0), raises=True
            )
        )
    esc = fmt is not None or self_read is not None
    return cm.outcome(
        evidence,
        default=Severity.MEDIUM,
        severity=Severity.HIGH if esc else None,
        reason=(
            ("appended data is a known format" if fmt else "arguments read the shortcut itself")
            if esc
            else None
        ),
    )
