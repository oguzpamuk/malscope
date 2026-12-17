"""LNK-003: Execution with a hidden window (catalog 8.11).

What/why: ``ShowCommand`` is ``SW_SHOWMINNOACTIVE`` (7) or ``SW_SHOWMINIMIZED``
(2) while the target is a LOLBin/script interpreter, or the arguments request a
hidden window (``-w h``, ``/min``, ``--headless``, ``vbHide``).

Severity: medium - hides the console from the user.

FP: low-medium.
"""

from __future__ import annotations

from malscope.checks.lnk import _common as lk
from malscope.checks.lnk import _patterns as pt
from malscope.checks.scr import _common as cm
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import ScoreCategory, Severity
from malscope.core.modelkeys import LNK
from malscope.core.models import Evidence

_MINIMIZED = {2: "SW_SHOWMINIMIZED", 7: "SW_SHOWMINNOACTIVE"}


@check(
    id="LNK-003",
    slug="LNK.WINDOW.HIDDEN",
    title="Shortcut runs with a hidden/minimised window",
    description=(
        "The shortcut starts a LOLBin minimised (ShowCommand 2/7) or its arguments request a "
        "hidden window (-w hidden, /min, --headless, vbHide). CL 4.10."
    ),
    recommendation="Review the launched command; hidden windows conceal execution from the user.",
    applies_to=("lnk",),
    default_severity=Severity.MEDIUM,
    score_category=ScoreCategory.CAPABILITY,
    attack=("T1564.003",),
    models=(LNK,),
    checklist_ref="4.10",
)
def lnk_hidden_window(ctx: CheckContext) -> CheckOutcome:
    """ShowCommand minimised + LOLBin, or hidden-window arguments."""
    lnk = ctx.model(LNK)
    evidence: list[Evidence] = []
    lol = lk.lolbin_target(lnk)
    if lnk.show_command in _MINIMIZED and lol:
        evidence.append(
            lk.lnk_field("LNK.SHOW_COMMAND", f"{lnk.show_command} ({_MINIMIZED[lnk.show_command]})")
        )
        evidence.append(lk.lnk_field(lol[0], lol[1]))
    args = (lnk.arguments or "")[: cm.MAX_SCAN_CHARS]
    for pid, regex in sorted(pt.HIDDEN_ARGS.items()):
        if m := regex.search(args):
            evidence.append(
                cm.match_evidence(ctx, cm.Match(pid, m.group(0).strip(), m.start()), args)
            )
    return cm.outcome(evidence, default=Severity.MEDIUM, patterns_evaluated=len(pt.HIDDEN_ARGS))
