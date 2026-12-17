"""SCR-021: BAT self-hiding and self-deleting command chain (catalog 8.12).

What/why: (a) relaunching itself hidden (``start /min ... %~0``, ``powershell
-w h ... %~f0``, ``mshta vbscript:CreateObject("WScript.Shell").Run ...,0``);
(b) deleting itself (``del %~f0``, ``(goto) 2>nul & del "%~f0"``); (c) a
UTF-16 BOM batch file (renders garbled in editors) is reported as evidence.

Severity: low; medium when (a) and (b) occur together.

FP: medium.
"""

from __future__ import annotations

from malscope.checks.scr import _common as cm
from malscope.checks.scr import _patterns as pt
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import ScoreCategory, Severity
from malscope.core.modelkeys import SCRIPT
from malscope.core.models import Evidence


@check(
    id="SCR-021",
    slug="SCR.BAT.SELF_HIDING",
    title="BAT self-hiding / self-deleting chain",
    description=(
        "The batch file relaunches itself hidden and/or deletes itself after running; a "
        "UTF-16 BOM batch file is noted. Escalated when relaunch and self-delete are "
        "combined. CL 4.5 (BAT)."
    ),
    recommendation="Reconstruct the executed commands; expect missing on-disk artefacts.",
    applies_to=("bat",),
    default_severity=Severity.LOW,
    score_category=ScoreCategory.CAPABILITY,
    attack=("T1059.003", "T1564.003"),
    models=(SCRIPT,),
    checklist_ref="4.5 (BAT)",
)
def scr_bat_self_hiding(ctx: CheckContext) -> CheckOutcome:
    """(a) relaunch hidden, (b) self delete, (c) UTF-16 BOM."""
    relaunch, raw = cm.scan_script(ctx, pt.BAT_RELAUNCH)
    delete, _ = cm.scan_script(ctx, pt.BAT_SELFDELETE)
    both = bool(relaunch) and bool(delete)
    evidence: list[Evidence] = [
        cm.match_evidence(ctx, m, raw, raises=both) for m in cm.dedupe(relaunch + delete)
    ]
    if evidence and ctx.data.head(2) in (b"\xff\xfe", b"\xfe\xff"):
        evidence.append(cm.field_evidence("BOM", "UTF-16"))
    return cm.outcome(
        evidence,
        default=Severity.LOW,
        severity=Severity.MEDIUM if both else None,
        reason="hidden relaunch combined with self-deletion" if both else None,
        patterns_evaluated=len(pt.BAT_RELAUNCH) + len(pt.BAT_SELFDELETE),
    )
