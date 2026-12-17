"""PDF-003: /Launch action (catalog 8.9).

What/why: an ``/S /Launch`` action; ``/F`` (file) and ``/P`` (parameters,
also inside ``/Win << >>``) are reported and a ``cmdline`` child is produced
by the pipeline. Running a program directly from a PDF is very rare.

Severity: high; critical when the launched file is a LOLBin or the
parameters contain ``cmd /c`` / ``powershell``.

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
from malscope.core.models import Evidence


@check(
    id="PDF-003",
    slug="PDF.ACTIVE.LAUNCH",
    title="PDF /Launch action",
    description=(
        "The PDF contains a /Launch action that starts a program. Critical when the target is "
        "a LOLBin or the parameters run cmd/powershell. CL 4.8."
    ),
    recommendation="Review the launched file and parameters (cmdline child).",
    applies_to=("pdf",),
    default_severity=Severity.HIGH,
    score_category=ScoreCategory.CAPABILITY,
    rule_ref="11.3/capability/download_cradle",
    dedup_key="lolbin_exec",
    attack=("T1204.002", "T1059"),
    models=(PDF,),
    checklist_ref="4.8",
)
def pdf_launch_action(ctx: CheckContext) -> CheckOutcome:
    """Launch objects with /F and /P values."""
    pdf = ctx.model(PDF)
    evidence: list[Evidence] = []
    crit = False
    for obj in fc.objects_with(pdf, "/Launch"):
        d = obj.dictionary_text[:65536]
        fm = pt.LAUNCH_F.search(d)
        target = (fm.group("v") or fm.group("w") or "") if fm else ""
        pm = pt.LAUNCH_P.search(d)
        params = pm.group("v") if pm else ""
        bad = bool(cm.is_lolbin_path(target)) or bool(pt.LAUNCH_CMD.search(params + " " + target))
        crit |= bad
        evidence.append(
            cm.field_evidence(
                "Launch", f"/F={target!r} /P={params!r}", location=fc.obj_loc(obj), raises=bad
            )
        )
    if not evidence and fc.kc(pdf, "/Launch"):
        evidence.append(cm.metric_evidence(f"/Launch={fc.kc(pdf, '/Launch')}"))
    return cm.outcome(
        evidence,
        default=Severity.HIGH,
        severity=Severity.CRITICAL if crit else None,
        reason="launch target is a LOLBin or runs cmd/powershell" if crit else None,
    )
