"""GEN-006: High-risk executable extension (catalog 8.1).

What: the final extension is one of ``.scr .pif .com .cpl .hta .jse .vbe .wsf
.wsh .sct .lnk .url .scf .library-ms .searchconnector-ms .msc .chm .one .xll
.appinstaller .settingcontent-ms .application .gadget .reg .inf``. ``.exe``,
``.dll``, ``.ps1`` and ``.js`` are deliberately absent (too common).

Why: these extensions are rarely legitimate in a mail/download context (CL 3.2).

Severity: low - a weak signal on its own.

FP: medium (internal ``.url``/``.lnk`` deployments).
"""

from __future__ import annotations

from typing import Final

from malscope.checks.gen._base import ev, finish
from malscope.checks.gen._names import SYNTHETIC_NAME_DETAIL, last_ext, name_is_synthetic, raw_name
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import EvidenceForm, ScoreCategory, Severity

RISKY_EXT: Final = frozenset(
    [
        ".scr",
        ".pif",
        ".com",
        ".cpl",
        ".hta",
        ".jse",
        ".vbe",
        ".wsf",
        ".wsh",
        ".sct",
        ".lnk",
        ".url",
        ".scf",
        ".library-ms",
        ".searchconnector-ms",
        ".msc",
        ".chm",
        ".one",
        ".xll",
        ".appinstaller",
        ".settingcontent-ms",
        ".application",
        ".gadget",
        ".reg",
        ".inf",
    ]
)


@check(
    id="GEN-006",
    title="High-risk executable file extension",
    description=(
        "The extension belongs to a set of executable or shell-handled formats that are "
        "rarely legitimate as mail attachments or downloads (CL 3.2)."
    ),
    recommendation="Confirm the sender and purpose before the file is opened by a user.",
    applies_to=("*",),
    default_severity=Severity.LOW,
    score_category=ScoreCategory.DELIVERY,
    attack=("T1204.002",),
    checklist_ref="3.2",
)
def gen_risky_extension(ctx: CheckContext) -> CheckOutcome:
    """Hit when the final extension is in the high-risk set."""
    if name_is_synthetic(ctx):  # ANL-02: never on pipeline-made names
        return CheckOutcome.not_applicable(SYNTHETIC_NAME_DETAIL)
    ext = last_ext(raw_name(ctx)) or ctx.claimed_extension
    if ext not in RISKY_EXT:
        return CheckOutcome.passed()
    return finish([ev(EvidenceForm.FIELD, f"extension={ext}")])
