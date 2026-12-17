"""SCR-019: HTA hidden / minimised window and application settings (catalog 8.12).

What/why: ``<hta:application>`` attributes ``windowstate=minimize``,
``showintaskbar=no``, ``border=none``, ``caption=no``, ``visible=no``; and
``window.resizeTo(0,0)``, ``window.moveTo(-NNN``. ``self.close()`` only counts
together with another indicator (closing right after execution).

Severity: medium - HTA running invisibly; legitimate HTA tools show a UI.

FP: low-medium.
"""

from __future__ import annotations

from malscope.checks.scr import _common as cm
from malscope.checks.scr import _patterns as pt
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import ScoreCategory, Severity
from malscope.core.modelkeys import SCRIPT


@check(
    id="SCR-019",
    slug="SCR.HTA.HIDDEN_WINDOW",
    title="HTA hidden/minimised window settings",
    description=(
        "The HTA hides its window (minimize, no taskbar, no border/caption, invisible, "
        "resize to 0x0, move off-screen). CL 4.5 (HTA)."
    ),
    recommendation="Review the HTA script blocks (html_script children) for the executed action.",
    applies_to=("hta",),
    default_severity=Severity.MEDIUM,
    score_category=ScoreCategory.CAPABILITY,
    attack=("T1218.005", "T1564.003"),
    models=(SCRIPT,),
    checklist_ref="4.5 (HTA)",
)
def scr_hta_hidden_window(ctx: CheckContext) -> CheckOutcome:
    """Inspect the hta:application tag attributes and window tricks."""
    raw, _ = cm.script_texts(ctx)
    text = cm.bounded(raw)
    matches: list[cm.Match] = []
    for tag in pt.HTA_TAG.finditer(text):
        for pid, regex in sorted(pt.HTA_ATTRS.items()):
            if m := regex.search(tag.group(0)):
                matches.append(cm.Match(pid, m.group(0), tag.start() + m.start()))
    script_hits = cm.find_all(ctx, pt.HTA_SCRIPT, text)
    others = [m for m in script_hits if m.pattern_id != "SCR_HTA_SELFCLOSE"]
    matches += others
    if matches:
        matches += [m for m in script_hits if m.pattern_id == "SCR_HTA_SELFCLOSE"][:1]
    evidence = [cm.match_evidence(ctx, m, text) for m in cm.dedupe(matches)]
    return cm.outcome(evidence, default=Severity.MEDIUM, patterns_evaluated=len(pt.HTA_ATTRS) + 3)
