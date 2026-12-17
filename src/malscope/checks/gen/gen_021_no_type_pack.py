"""GEN-021: No type-specific check pack (coverage gap) (catalog 8.1, PRD FR-23).

What: the real type was recognised, but no enabled type-specific (MVP) check
family covers it (``ctx.features.type_pack_available`` is False). ``unknown``
and ``text`` are excluded. Evidence: ``type=apk, missing_pack=APK``.

Why: makes the analysis boundary explicit so AI and analyst read "no findings"
correctly.

Severity: info.

FP: not applicable.
"""

from __future__ import annotations

from malscope.checks.gen._base import ev, finish
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import EvidenceForm, ScoreCategory, Severity
from malscope.core.filetypes import TYPE_PACK_FAMILIES, FileType


@check(
    id="GEN-021",
    slug="CORE.COVERAGE.NO_TYPE_PACK",
    title="No type-specific check pack for this file type",
    description=(
        "The file type was recognised but no type-specific checks are available for it; "
        "absence of findings is not evidence of safety (PRD FR-23)."
    ),
    recommendation="Use a type-specific tool for this format or analyse it manually.",
    applies_to=("*",),
    default_severity=Severity.INFO,
    score_category=ScoreCategory.META,
    checklist_ref="—",
)
def gen_no_type_pack(ctx: CheckContext) -> CheckOutcome:
    """Hit when the shared feature reports a missing type pack."""
    if ctx.features.type_pack_available or ctx.real_type in (FileType.UNKNOWN, FileType.TEXT):
        return CheckOutcome.passed()
    family = TYPE_PACK_FAMILIES.get(ctx.real_type, ctx.real_type.value.upper())
    return finish([ev(EvidenceForm.FIELD, f"type={ctx.real_type.value}, missing_pack={family}")])
