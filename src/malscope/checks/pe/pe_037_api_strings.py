"""PE-037: Suspicious APIs as strings (dynamic resolution candidates) (catalog 8.3).

What: API names of the PE-009/PE-010/PE-017 sets that are **not** imported but
occur as whole-word strings (ASCII or UTF-16LE). At least 3 distinct APIs are
required. Evidence: API names + offsets.

Why: APIs resolved via ``GetProcAddress`` are stored as strings to keep the
import table clean (CL 4.1, 6.4 OB-3).

Severity: low; medium when the PE-007 minimal-import condition also holds
(structural property of the same artifact, no CMB needed).

FP: medium (legitimate dynamic loading).
"""

from __future__ import annotations

from malscope.checks.gen._base import finish
from malscope.checks.gen._text import hit_evidence, search_all, text_index
from malscope.checks.pe._patterns import DYNAMIC_API_RE, import_map, norm_api
from malscope.checks.pe.pe_007_minimal_imports import is_minimal
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import ScoreCategory, Severity
from malscope.core.modelkeys import PE, TEXT


@check(
    id="PE-037",
    title="Injection/evasion API names present only as strings",
    description=(
        "Several sensitive API names appear as strings but are not imported, which "
        "suggests run-time resolution to hide capabilities (CL 4.1, 6.4 OB-3)."
    ),
    recommendation="Look for GetProcAddress/hash-resolution routines referencing these strings.",
    applies_to=("pe_exe", "pe_dll"),
    default_severity=Severity.LOW,
    score_category=ScoreCategory.CAPABILITY,
    dedup_key="injection",
    attack=("T1027.007", "T1106"),
    models=(PE, TEXT),
    checklist_ref="4.1, 6.4 OB-3",
    params={"min_distinct": 3},
)
def pe_api_strings(ctx: CheckContext) -> CheckOutcome:
    """Hit on >= 3 non-imported sensitive API strings; escalate with minimal imports."""
    pe = ctx.model(PE)
    imports = import_map(pe)
    idx = text_index(ctx.model(TEXT))
    hits = [h for h in search_all(idx, (DYNAMIC_API_RE,), ctx) if norm_api(h.value) not in imports]
    distinct = {norm_api(h.value) for h in hits}
    if len(distinct) < ctx.param("min_distinct", 3):
        return CheckOutcome.passed()
    minimal, _ = is_minimal(ctx, pe)
    return finish(
        (hit_evidence(idx, h, ctx, raises=minimal) for h in hits),
        severity=Severity.MEDIUM if minimal else None,
        reason="minimal import table (PE-007 condition) on the same artifact" if minimal else None,
    )
