r"""STR-017: Virtual machine / sandbox artefact strings (catalog 8.2).

What: ``VBoxGuest``, ``VBoxService``, ``VBoxTray``, ``vmtoolsd``, ``vmhgfs``,
``vmmouse``, ``HARDWARE\ACPI\DSDT\VBOX__``, ``qemu-ga``, ``SbieDll.dll``,
``cmdvrt32.dll``, ``VMwareVMware``, ``KVMKVMKVM``, ``Microsoft Hv``,
``prl_tools`` and hypervisor MAC OUIs (``08:00:27``, ``00:0C:29``,
``00:50:56``, ``00:15:5D``, ``52:54:00``).

Why: sandbox evasion; one string is weak, several distinct artefacts indicate a
check list (CL 6.5 AA-3).

Severity: low; medium with >= 3 distinct artefacts (``min_distinct``).

FP: medium (virtualisation software, VM tools, inventory software).
"""

from __future__ import annotations

from malscope.checks.gen._base import finish
from malscope.checks.gen._text import hit_evidence, search_all, text_index
from malscope.checks.str import _patterns as sp
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import ScoreCategory, Severity
from malscope.core.modelkeys import TEXT


@check(
    id="STR-017",
    title="Virtual machine or sandbox artefact strings",
    description=(
        "Names of hypervisor drivers, guest tools, sandbox DLLs or VM MAC prefixes suggest "
        "environment checks used to evade analysis (CL 6.5 AA-3)."
    ),
    recommendation="Expect environment-dependent behaviour in dynamic analysis.",
    applies_to=("*",),
    default_severity=Severity.LOW,
    score_category=ScoreCategory.CAPABILITY,
    rule_ref="11.3/capability/anti_analysis",
    dedup_key="anti_analysis",
    attack=("T1497.001",),
    models=(TEXT,),
    checklist_ref="6.5 AA-3",
    params={"min_distinct": 3},
)
def str_vm_artefacts(ctx: CheckContext) -> CheckOutcome:
    """Hit on VM artefacts; escalate on several distinct ones."""
    idx = text_index(ctx.model(TEXT))
    hits = list(search_all(idx, (sp.VM_ARTEFACTS,), ctx))
    distinct = {h.value.lower().replace("-", ":")[:8] for h in hits}
    escalate = len(distinct) >= ctx.param("min_distinct", 3)
    return finish(
        (hit_evidence(idx, h, ctx, raises=escalate) for h in hits),
        severity=Severity.MEDIUM if escalate else None,
        reason=f"{len(distinct)} distinct VM/sandbox artefacts" if escalate else None,
    )
