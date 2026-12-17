"""PE-014: Process / system discovery and environment check APIs (catalog 8.3).

What: ``CreateToolhelp32Snapshot`` + ``Process32First`` + ``Process32Next``
**and** at least two of ``GetSystemInfo``, ``GlobalMemoryStatusEx``,
``GetDiskFreeSpaceEx``, ``GetSystemMetrics``.

Why: environment inspection (RAM/CPU/disk sandbox checks) and process
listing; very common, hence low (CL 14.2).

Severity: low.

FP: high.
"""

from __future__ import annotations

from malscope.checks.gen._base import finish
from malscope.checks.pe._patterns import ENV_PROBES, TOOLHELP, import_evidence, import_map, present
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import ScoreCategory, Severity
from malscope.core.modelkeys import PE


@check(
    id="PE-014",
    title="Process enumeration and environment probing APIs",
    description=(
        "Process enumeration together with hardware/environment probing APIs is "
        "imported, a common sandbox-detection profile (CL 14.2)."
    ),
    recommendation="Context only; correlate with other anti-analysis findings.",
    applies_to=("pe_exe", "pe_dll"),
    default_severity=Severity.LOW,
    score_category=ScoreCategory.CAPABILITY,
    dedup_key="anti_analysis",
    attack=("T1057", "T1082", "T1497.001"),
    models=(PE,),
    checklist_ref="14.2",
)
def pe_discovery_apis(ctx: CheckContext) -> CheckOutcome:
    """Hit on the toolhelp triple plus >= 2 environment probes."""
    pe = ctx.model(PE)
    imports = import_map(pe)
    triple = [present(imports, g) for g in TOOLHELP]
    probes = present(imports, ENV_PROBES)
    if not all(triple) or len(probes) < 2:
        return CheckOutcome.passed()
    return finish(import_evidence(imports, set().union(*triple) | probes))
