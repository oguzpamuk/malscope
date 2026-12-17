"""SCR-018: VBScript / JScript WSH object usage (catalog 8.12).

What/why: ``CreateObject``/``new ActiveXObject``/``GetObject`` with
``WScript.Shell``, ``Shell.Application``, ``Scripting.FileSystemObject``,
``WScript.Network``, ``Schedule.Service`` or ``winmgmts:`` - system access of
a WSH script. Weak alone, but gives context (shell + filesystem access in an
email attachment).

Severity: low - common in legitimate WSH scripts.

FP: high.
"""

from __future__ import annotations

from malscope.checks.scr import _common as cm
from malscope.checks.scr import _patterns as pt
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import ScoreCategory, Severity
from malscope.core.modelkeys import SCRIPT


@check(
    id="SCR-018",
    slug="SCR.WSH.OBJECTS",
    title="WSH object usage (VBScript/JScript)",
    description=(
        "The script instantiates WSH objects giving shell, filesystem, network, scheduler or "
        "WMI access (WScript.Shell, Shell.Application, FileSystemObject, winmgmts). CL 4.5."
    ),
    recommendation="Use as context together with other SCR findings.",
    applies_to=("vbs", "js", "wsf", "sct", "hta"),
    default_severity=Severity.LOW,
    score_category=ScoreCategory.CAPABILITY,
    attack=("T1059.005", "T1059.007"),
    models=(SCRIPT,),
    checklist_ref="4.5",
)
def scr_wsh_objects(ctx: CheckContext) -> CheckOutcome:
    """List instantiated WSH ProgIDs."""
    matches, raw = cm.scan_script(ctx, {"SCR_WSH_PROGID": pt.WSH_OBJECTS})
    evidence = [cm.match_evidence(ctx, m, raw) for m in cm.dedupe(matches)]
    return cm.outcome(evidence, default=Severity.LOW, patterns_evaluated=1)
