"""PDF-007: Name obfuscation with hex escapes (catalog 8.9).

What/why: names containing ``#xx`` escapes whose normalised form differs
(``/J#61vaScript`` -> ``/JavaScript``). Names with only ``#20`` (spaces, normal
in font names) are ignored. Defeats keyword-based filters.

Severity: medium; high when an escaped name normalises to ``/JavaScript``,
``/JS``, ``/OpenAction``, ``/Launch`` or ``/EmbeddedFile``.

FP: low.
"""

from __future__ import annotations

from malscope.checks.pdf import _common as fc
from malscope.checks.pdf import _patterns as pt
from malscope.checks.scr import _common as cm
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import ScoreCategory, Severity
from malscope.core.modelkeys import PDF


@check(
    id="PDF-007",
    slug="PDF.OBFUSCATION.NAME_ESCAPE",
    title="Hex-escaped PDF names",
    description=(
        "PDF names are written with #xx escapes that change their normalised form. Escalated "
        "when the hidden name is /JavaScript, /JS, /OpenAction, /Launch or /EmbeddedFile. CL 4.8."
    ),
    recommendation="Treat the hidden keywords as present; review the affected objects.",
    applies_to=("pdf",),
    default_severity=Severity.MEDIUM,
    score_category=ScoreCategory.CAPABILITY,
    rule_ref="11.3/capability/layered_obfuscation",
    dedup_key="obfuscation",
    attack=("T1027",),
    models=(PDF,),
    checklist_ref="4.8",
)
def pdf_name_obfuscation(ctx: CheckContext) -> CheckOutcome:
    """Compare raw and normalised names per object."""
    pdf = ctx.model(PDF)
    evidence = []
    sensitive = False
    for obj in pdf.objects:
        for raw, norm in zip(obj.raw_names, obj.names, strict=False):
            escapes = pt.HEX_ESCAPE.findall(raw)
            if not escapes or all(e == "#20" for e in escapes) or raw == norm:
                continue
            s = norm in pt.SENSITIVE_NAMES
            sensitive |= s
            evidence.append(
                cm.field_evidence("name", f"{raw} -> {norm}", location=fc.obj_loc(obj), raises=s)
            )
    return cm.outcome(
        evidence,
        default=Severity.MEDIUM,
        severity=Severity.HIGH if sensitive else None,
        reason="escaped name hides an active-content keyword" if sensitive else None,
    )
