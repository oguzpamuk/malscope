"""PE-015: Persistence and service APIs (catalog 8.3).

What: ``RegSetValueEx`` + ``RegCreateKeyEx``/``RegOpenKeyEx``; ``CreateService``,
``ChangeServiceConfig(2)``; COM task scheduler: ``CoCreateInstance`` +
``ITaskService`` / ``{0F87369F-A4E5-4CFC-BD3E-73E6154572DD}`` string.

Why: persistence capability; very common in installers (CL 6.9 CP-2, 14.2).

Severity: low; medium when the text view also holds a Run key or the Startup
folder path (same-artifact property).

FP: high (installers and services).
"""

from __future__ import annotations

from dataclasses import replace

from malscope.checks.gen._base import finish
from malscope.checks.pe._patterns import (
    REG_OPEN,
    REG_SET,
    SERVICE,
    TASK_COM_RE,
    api_set,
    import_evidence,
    import_map,
    present,
)
from malscope.checks.pe._text import string_hits, strings_index
from malscope.checks.str._patterns import RUN_KEY_OR_STARTUP
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import ScoreCategory, Severity
from malscope.core.modelkeys import PE


@check(
    id="PE-015",
    title="Persistence and service APIs",
    description=(
        "Registry-write, service-creation or COM task-scheduler APIs are imported, which "
        "enable persistence (CL 6.9 CP-2, 14.2)."
    ),
    recommendation="Identify the registry keys or services written; installers are common FPs.",
    applies_to=("pe_exe", "pe_dll"),
    default_severity=Severity.LOW,
    score_category=ScoreCategory.CAPABILITY,
    rule_ref="11.3/capability/persistence",
    dedup_key="persistence",
    attack=("T1547.001", "T1543.003"),
    models=(PE,),
    checklist_ref="6.9 CP-2, 14.2",
)
def pe_persistence_apis(ctx: CheckContext) -> CheckOutcome:
    """Hit on persistence API patterns; escalate with Run key/Startup strings."""
    pe = ctx.model(PE)
    imports = import_map(pe)
    names: set[str] = set()
    reg_set, reg_open = present(imports, REG_SET), present(imports, REG_OPEN)
    if reg_set and reg_open:
        names |= reg_set | reg_open
    names |= present(imports, SERVICE)
    idx = strings_index(ctx)
    evidence = []
    cocreate = present(imports, api_set("CoCreateInstance"))
    if cocreate:
        task_hits, task_ev = string_hits(ctx, (TASK_COM_RE,), idx)
        if task_hits:
            names |= cocreate
            evidence += task_ev
    if not names:
        return CheckOutcome.passed()
    _, run_ev = string_hits(ctx, RUN_KEY_OR_STARTUP, idx)
    escalate = bool(run_ev)
    evidence += [replace(e, raises_severity=True) for e in run_ev]
    return finish(
        import_evidence(imports, names) + evidence,
        severity=Severity.MEDIUM if escalate else None,
        reason="Run key or Startup folder path present in strings" if escalate else None,
    )
