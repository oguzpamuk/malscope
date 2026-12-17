"""PE-008: Ordinal-only imports (catalog 8.3).

What: share of imports by ordinal >= 50 % and count >= 5. Imports from
``ws2_32.dll``, ``oleaut32.dll``, ``wsock32.dll``, ``mfc*.dll`` and
``comctl32.dll`` are excluded from numerator and denominator (ordinal use is
normal there).

Why: may hide API names (CL 4.1).

Severity: low.

FP: medium.
"""

from __future__ import annotations

from malscope.checks.gen._base import ev, finish
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import EvidenceForm, EvidenceKind, ScoreCategory, Severity
from malscope.core.modelkeys import PE


def _excluded(dll: str) -> bool:
    d = dll.lower()
    return d in ("ws2_32.dll", "oleaut32.dll", "wsock32.dll", "comctl32.dll") or (
        d.startswith("mfc") and d.endswith(".dll")
    )


@check(
    id="PE-008",
    title="Imports mostly by ordinal",
    description=(
        "Most imported functions are referenced by ordinal only, hiding API " "names (CL 4.1)."
    ),
    recommendation="Resolve the ordinals against the exporting DLL versions.",
    applies_to=("pe_exe", "pe_dll"),
    default_severity=Severity.LOW,
    score_category=ScoreCategory.STRUCTURE,
    attack=("T1027",),
    models=(PE,),
    checklist_ref="4.1",
    params={"min_ratio": 0.5, "min_count": 5},
)
def pe_ordinal_imports(ctx: CheckContext) -> CheckOutcome:
    """Hit when ordinal-only imports dominate."""
    pe = ctx.model(PE)
    if pe.is_dotnet:
        return CheckOutcome.passed()
    relevant = [i for i in pe.imports if not _excluded(i.dll)]
    ordinals = [i for i in relevant if i.name is None and i.ordinal is not None]
    if not relevant:
        return CheckOutcome.passed()
    ratio = len(ordinals) / len(relevant)
    if len(ordinals) < ctx.param("min_count", 5) or ratio < ctx.param("min_ratio", 0.5):
        return CheckOutcome.passed()
    evidence = [
        ev(
            EvidenceForm.METRIC,
            f"ordinal_imports={len(ordinals)} total={len(relevant)} ratio={ratio:.2f}",
            kind=EvidenceKind.INFERRED,
        )
    ]
    evidence += [
        ev(EvidenceForm.IMPORT, f"{i.dll.lower()}!#{i.ordinal}", kind=EvidenceKind.INFERRED)
        for i in ordinals[:10]
    ]
    return finish(evidence)
