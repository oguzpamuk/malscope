"""LNK-007: Displayed name/extension does not match the target (catalog 8.11).

What/why: the LNK file name with ``.lnk`` removed ends with a document
extension (``DOC_EXT``), or the ``NAME_STRING`` description mentions one, but
the target is a LOLBin or an ``EXEC_EXT`` file (``Invoice.pdf.lnk`` ->
``powershell.exe``).

Severity: medium - makes the user believe a document is opened.

FP: low.
"""

from __future__ import annotations

import re

from malscope.checks.lnk import _common as lk
from malscope.checks.scr import _common as cm
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import ScoreCategory, Severity
from malscope.core.modelkeys import LNK
from malscope.core.models import Evidence

_DOC_IN_TEXT = re.compile(
    r"\.(?:" + "|".join(sorted(e[1:] for e in cm.DOC_EXT)) + r")\b", re.IGNORECASE
)


@check(
    id="LNK-007",
    slug="LNK.NAME.TARGET_MISMATCH",
    title="Shortcut name looks like a document but targets an executable",
    description=(
        "The shortcut name or description carries a document extension while the target is "
        "a LOLBin or executable file (e.g. Invoice.pdf.lnk -> powershell.exe). CL 4.10."
    ),
    recommendation="Treat as masquerading; review the target command line.",
    applies_to=("lnk",),
    default_severity=Severity.MEDIUM,
    score_category=ScoreCategory.DELIVERY,
    rule_ref="11.3/delivery/double_ext_rtlo_icon",
    attack=("T1036.008",),
    models=(LNK,),
    checklist_ref="4.10",
)
def lnk_name_mismatch(ctx: CheckContext) -> CheckOutcome:
    """Document-looking name/description + executable target."""
    lnk = ctx.model(LNK)
    target = lk.lolbin_target(lnk) or next(
        ((f, v, cm.basename(v)) for f, v in lk.targets(lnk) if cm.is_exec_name(v)), None
    )
    if target is None:
        return CheckOutcome.passed()
    evidence: list[Evidence] = []
    name = ctx.display_name
    stem = name[:-4] if name.lower().endswith(".lnk") else name
    if (cm.ext_of(stem) or "") in cm.DOC_EXT and stem != name:
        evidence.append(cm.field_evidence("file_name", name))
    if lnk.name_string and _DOC_IN_TEXT.search(lnk.name_string[:4096]):
        evidence.append(lk.lnk_field("LNK.NAME_STRING", lnk.name_string))
    if evidence:
        evidence.append(lk.lnk_field(target[0], target[1]))
    return cm.outcome(evidence, default=Severity.MEDIUM)
