"""PE-007: Minimal import table (dynamic API resolution) (catalog 8.3).

What: <= 10 imported functions **and** at least two of ``LoadLibrary``,
``GetProcAddress``, ``VirtualAlloc``, ``VirtualProtect``, ``GetModuleHandle``,
``LdrLoadDll``, ``LdrGetProcedureAddress``; or no imports at all in a file
>= 10 KB. Statically linked Go binaries (``.go.buildinfo`` section or
``Go build ID:`` string) and .NET images are excluded.

Why: APIs are resolved at run time - packer or API hashing (CL 4.1, 6.1, 3.6).

Severity: medium.

FP: medium (small utilities, some compilers).
"""

from __future__ import annotations

from malscope.checks.gen._base import ev, finish
from malscope.checks.gen._text import text_index
from malscope.checks.pe._patterns import api_set, import_evidence, import_map, present, section_name
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import EvidenceForm, EvidenceKind, ScoreCategory, Severity
from malscope.core.modelkeys import PE, TEXT
from malscope.core.parsed import PeModel

RESOLVERS = api_set(
    "LoadLibrary",
    "GetProcAddress",
    "VirtualAlloc",
    "VirtualProtect",
    "GetModuleHandle",
    "LdrLoadDll",
    "LdrGetProcedureAddress",
)


def is_go_binary(ctx: CheckContext, pe: PeModel) -> bool:
    """True for statically linked Go binaries."""
    if any(section_name(s.name) == ".go.buildinfo" for s in pe.sections):
        return True
    view = ctx.try_model(TEXT)
    return view is not None and "Go build ID:" in text_index(view).text


def is_minimal(ctx: CheckContext, pe: PeModel, max_imports: int = 10) -> tuple[bool, set[str]]:
    """Evaluate the PE-007 condition (shared with PE-037)."""
    if pe.is_dotnet or is_go_binary(ctx, pe):
        return False, set()
    imports = import_map(pe)
    if not pe.imports:
        return ctx.data.size >= 10 * 1024, set()
    used = present(imports, RESOLVERS)
    return len(pe.imports) <= max_imports and len(used) >= 2, used


@check(
    id="PE-007",
    title="Minimal import table (dynamic API resolution)",
    description=(
        "The import table is (almost) empty apart from loader APIs, which means the real "
        "API set is resolved at run time (CL 4.1, 6.1)."
    ),
    recommendation="Look for API-hashing routines or a packer stub; unpack before analysis.",
    applies_to=("pe_exe", "pe_dll"),
    default_severity=Severity.MEDIUM,
    score_category=ScoreCategory.STRUCTURE,
    rule_ref="11.3/structure/minimal_imports",
    attack=("T1027.007", "T1106"),
    models=(PE,),
    checklist_ref="4.1, 6.1",
    params={"max_imports": 10},
)
def pe_minimal_imports(ctx: CheckContext) -> CheckOutcome:
    """Hit on a minimal import table with resolver APIs, or no imports."""
    pe = ctx.model(PE)
    minimal, used = is_minimal(ctx, pe, ctx.param("max_imports", 10))
    if not minimal:
        return CheckOutcome.passed()
    evidence = [
        ev(
            EvidenceForm.METRIC,
            f"imported_functions={len(pe.imports)} resolver_apis={len(used)}",
            kind=EvidenceKind.INFERRED,
        )
    ]
    evidence += import_evidence(import_map(pe), used)
    return finish(evidence)
