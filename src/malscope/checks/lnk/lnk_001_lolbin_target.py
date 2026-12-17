"""LNK-001: Shortcut target is a LOLBin or script interpreter (catalog 8.11).

What/why: the resolved target (LinkTargetIDList/LinkInfo path, RELATIVE_PATH or
EnvironmentVariableDataBlock, with ``%COMSPEC%``/``%SystemRoot%`` expanded) has
a file name in ``LOLBINS`` (with or without ``.exe``). A shortcut that opens a
command interpreter instead of a document is the core of LNK initial access.

Severity: high - routinely seen in attack chains, unusual in mail/download context.

FP: medium - corporate management shortcuts.
"""

from __future__ import annotations

from malscope.checks.lnk import _common as lk
from malscope.checks.scr import _common as cm
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import ScoreCategory, Severity
from malscope.core.modelkeys import LNK


@check(
    id="LNK-001",
    slug="LNK.TARGET.LOLBIN",
    title="Shortcut target is a LOLBin or script interpreter",
    description=(
        "The shortcut launches a living-off-the-land binary or script interpreter "
        "(cmd, powershell, mshta, rundll32, wscript ...) instead of opening a document. CL 4.10."
    ),
    recommendation="Review the command line (cmdline child) and the SCR findings raised on it.",
    applies_to=("lnk",),
    default_severity=Severity.HIGH,
    score_category=ScoreCategory.CAPABILITY,
    rule_ref="11.3/capability/download_cradle",
    dedup_key="lolbin_exec",
    attack=("T1204.002", "T1218"),
    models=(LNK,),
    checklist_ref="4.10",
)
def lnk_lolbin_target(ctx: CheckContext) -> CheckOutcome:
    """Hit when the resolved target names a LOLBin."""
    found = lk.lolbin_target(ctx.model(LNK))
    if found is None:
        return CheckOutcome.passed()
    field, value, prog = found
    return cm.outcome(
        [lk.lnk_field(field, value), cm.metric_evidence(f"lolbin={prog}")], default=Severity.HIGH
    )
