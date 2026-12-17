r"""PE-018: Driver - dangerous kernel APIs (catalog 8.3).

What: ``MmMapIoSpace(Ex)``, ``ZwTerminateProcess``, ``ZwOpenProcess``,
``ObRegisterCallbacks``, ``PsSetCreateProcessNotifyRoutine(Ex)``,
``CmRegisterCallback(Ex)``, ``ZwMapViewOfSection`` + ``\Device\PhysicalMemory``,
``readmsr``/``__readmsr`` + ``writemsr`` strings. ``\Device\`` and
``\DosDevices\`` strings are added as evidence.

Why: typical API set of BYOVD / EDR-killer and rootkit drivers; legitimate
hardware drivers also map physical memory, hence base medium
(CL 4.1 driver, 14.2).

Severity: medium; high when process termination / callback removal APIs are
combined with physical memory APIs.

FP: medium (hardware/overclocking drivers - which are also the BYOVD supply).
"""

from __future__ import annotations

from malscope.checks.gen._base import finish
from malscope.checks.pe._patterns import (
    DEVICE_RE,
    DRIVER_APIS,
    DRIVER_KILL,
    DRIVER_PHYSMEM,
    MSR_RE,
    PHYSMEM_RE,
    api_set,
    import_evidence,
    import_map,
    present,
)
from malscope.checks.pe._text import string_hits, strings_index
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import ScoreCategory, Severity
from malscope.core.modelkeys import PE


@check(
    id="PE-018",
    title="Driver imports dangerous kernel APIs",
    description=(
        "A kernel driver imports process-termination, callback or physical-memory APIs "
        "typical for BYOVD/EDR-killer and rootkit drivers (CL 4.1, 14.2)."
    ),
    recommendation="Check the driver hash against vulnerable-driver block lists (LOLDrivers).",
    applies_to=("pe_driver",),
    default_severity=Severity.MEDIUM,
    score_category=ScoreCategory.CAPABILITY,
    dedup_key="kernel",
    attack=("T1068", "T1562.001", "T1014"),
    models=(PE,),
    checklist_ref="4.1 driver, 14.2",
)
def pe_driver_kernel_apis(ctx: CheckContext) -> CheckOutcome:
    """Hit on dangerous kernel APIs; escalate on kill + physical memory."""
    pe = ctx.model(PE)
    imports = import_map(pe)
    used = present(imports, DRIVER_APIS - api_set("ZwMapViewOfSection"))
    idx = strings_index(ctx)
    physmem_hits, physmem_ev = string_hits(ctx, (PHYSMEM_RE,), idx)
    section_map = present(imports, api_set("ZwMapViewOfSection"))
    physical = bool(present(imports, DRIVER_PHYSMEM))
    extra = list(physmem_ev) if section_map and physmem_hits else []
    if extra:
        used |= section_map
        physical = True
    msr_read, msr_read_ev = string_hits(ctx, (MSR_RE[0],), idx)
    msr_write, msr_write_ev = string_hits(ctx, (MSR_RE[1],), idx)
    if msr_read and msr_write:
        extra += msr_read_ev + msr_write_ev
    if not used and not extra:
        return CheckOutcome.passed()
    _, device_ev = string_hits(ctx, (DEVICE_RE,), idx)
    escalate = bool(present(imports, DRIVER_KILL)) and physical
    return finish(
        import_evidence(imports, used, raises=escalate) + extra + device_ev,
        severity=Severity.HIGH if escalate else None,
        reason=(
            "process termination/callback APIs with physical memory access" if escalate else None
        ),
    )
