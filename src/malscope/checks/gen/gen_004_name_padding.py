r"""GEN-004: Whitespace padding in the file name (catalog 8.1).

What: five or more consecutive spaces, ``_``, ``.`` or U+2000-U+200A/U+3000
right before the final extension (``[\s\u2000-\u200A\u3000_.]{5,}\.\w{2,5}$``).

Why: user interfaces that truncate long names (mail clients, Explorer) then
hide the real extension (CL 3.2).

Severity: medium; high when the extension after the padding is in ``EXEC_EXT``.

FP: low.
"""

from __future__ import annotations

from malscope.checks.gen._base import ev, finish
from malscope.checks.gen._magic import EXEC_EXT
from malscope.checks.gen._names import SYNTHETIC_NAME_DETAIL, last_ext, name_is_synthetic, raw_name
from malscope.checks.gen._patterns import NAME_PADDING
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import EvidenceForm, ScoreCategory, Severity


@check(
    id="GEN-004",
    title="File name is padded before the extension",
    description=(
        "A run of padding characters before the final extension pushes the real extension "
        "out of view in truncating user interfaces (CL 3.2)."
    ),
    recommendation="Inspect the full name and the real type before opening the file.",
    applies_to=("*",),
    default_severity=Severity.MEDIUM,
    score_category=ScoreCategory.DELIVERY,
    rule_ref="11.3/delivery/double_ext_rtlo_icon",
    attack=("T1036",),
    checklist_ref="3.2",
)
def gen_name_padding(ctx: CheckContext) -> CheckOutcome:
    """Hit when a padding run directly precedes the final extension."""
    if name_is_synthetic(ctx):  # ANL-02: never on pipeline-made names
        return CheckOutcome.not_applicable(SYNTHETIC_NAME_DETAIL)
    name = raw_name(ctx)[-4096:]
    m = NAME_PADDING.search(name)
    if m is None:
        return CheckOutcome.passed()
    ext = last_ext(name) or ""
    escalate = ext in EXEC_EXT
    pad = len(m.group(0)) - len(ext)
    return finish(
        [
            ev(
                EvidenceForm.FIELD,
                f"{pad} padding characters before {ext}",
                pattern_id=NAME_PADDING.id,
                raises=escalate,
            )
        ],
        severity=Severity.HIGH if escalate else None,
        reason="padding hides an executable extension" if escalate else None,
    )
