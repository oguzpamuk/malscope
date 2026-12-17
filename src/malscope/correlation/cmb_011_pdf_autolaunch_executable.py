"""CMB-011: PDF auto action launches an embedded executable (catalog 8.20).

What/why: on one PDF: (a) PDF-002 (``/OpenAction`` or ``/AA`` runs on open)
AND (b) a launch primitive - PDF-003 (``/Launch`` action) on the PDF or
PDF-010 with an ``exportDataObject ... nLaunch`` evidence on one of its
``pdf_js`` children - AND (c) an ``/EmbeddedFile`` child whose real type is
executable (``EXEC_TYPES``). Together the document drops and starts the
attachment as soon as it is opened: catalog §2 (d)/(e) "auto-execution of an
embedded executable" (ANL-13; PDF-010 alone keeps it high).

Severity: critical - three independent structural facts on one document
describe a complete open-and-run chain; no benign PDF workflow needs it.

FP: very low - kiosk/installer PDFs that launch a bundled program would
match, but Acrobat blocks them by default and they are not mailed.
"""

from __future__ import annotations

from malscope.core.check import CheckOutcome, check
from malscope.core.context import CorrelationContext
from malscope.core.enums import CheckScope, ScoreCategory, Severity
from malscope.core.filetypes import EXEC_TYPES, FileType
from malscope.correlation import _common as kx

#: Evidence marker of an attachment auto-launch in PDF JavaScript (PDF-010).
_LAUNCH_JS = "exportdataobject"


@check(
    id="CMB-011",
    slug="CMB.PDF.AUTO_LAUNCH_EXECUTABLE",
    title="PDF auto action launches an embedded executable",
    description=(
        "The PDF runs an action on open (/OpenAction or /AA), has a launch primitive "
        "(/Launch or JavaScript exportDataObject with nLaunch) and carries an executable "
        "/EmbeddedFile: opening the document drops and starts the payload. CL 4.8, 11.3."
    ),
    recommendation=(
        "Treat as a dropper; do not open; analyse the embedded executable child and block "
        "the sender."
    ),
    applies_to=("pdf",),
    default_severity=Severity.CRITICAL,
    score_category=ScoreCategory.CAPABILITY,
    rule_ref="11.3/capability/autoexec_doc",
    dedup_key="pdf_autolaunch",
    attack=("T1204.002", "T1203"),
    scope=CheckScope.CORRELATION,
    checklist_ref="4.8, 11.3",
)
def cmb_pdf_autolaunch_executable(ctx: CorrelationContext) -> CheckOutcome:
    """Auto action + launch primitive + executable embedded file on one PDF."""
    here = frozenset({ctx.artifact.id})
    auto = kx.any_of(ctx, ["PDF-002"], here)
    if not auto:
        return CheckOutcome.passed()
    kids = kx.children(ctx, ctx.artifact.id)
    launch = kx.any_of(ctx, ["PDF-003"], here)
    js_kids = frozenset(a for a in kids if kx.real_type(ctx, a) is FileType.PDF_JS)
    launch += [
        f
        for f in kx.any_of(ctx, ["PDF-010"], js_kids)
        if any(_LAUNCH_JS in e.value.lower() for e in f.evidence)
    ]
    if not launch:
        return CheckOutcome.passed()
    payload = kx.any_of(ctx, ["PDF-004"], here)
    exec_kids = [a for a in kids if kx.real_type(ctx, a) in EXEC_TYPES]
    if not (payload and exec_kids):
        return CheckOutcome.passed()
    return kx.hit(ctx, [auto[0], launch[0], payload[0]])
