"""SCR-009: Reflective assembly loading / inline C# (catalog 8.12).

What/why: ``[Reflection.Assembly]::Load``, ``[AppDomain]::CurrentDomain.Load``,
``Add-Type -TypeDefinition``, ``DllImport("kernel32"``, ``Marshal::Copy`` /
``GetDelegateForFunctionPointer`` and ``VirtualAlloc`` in PowerShell text:
running .NET payloads or shellcode without touching disk.

Severity: medium; high when the loaded bytes come from ``FromBase64String``
or a network download in the same expression.

FP: medium - administration scripts use ``Add-Type``.
"""

from __future__ import annotations

from malscope.checks.scr import _common as cm
from malscope.checks.scr import _patterns as pt
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import ScoreCategory, Severity
from malscope.core.modelkeys import SCRIPT


@check(
    id="SCR-009",
    slug="SCR.POWERSHELL.REFLECTION_LOAD",
    title="Reflective assembly load / inline C#",
    description=(
        "The PowerShell text loads assemblies reflectively or compiles inline C# with native "
        "interop (Assembly::Load, AppDomain.Load, Add-Type, DllImport, Marshal). Escalated when "
        "the bytes come from base64 decoding or a download. CL 4.5."
    ),
    recommendation=(
        "Decode the loaded byte array (child artifact) and analyse it as a PE/.NET file."
    ),
    applies_to=("ps1", "cmdline"),
    default_severity=Severity.MEDIUM,
    score_category=ScoreCategory.CAPABILITY,
    rule_ref="11.3/capability/injection_shellcode",
    dedup_key="injection",
    attack=("T1620", "T1027"),
    models=(SCRIPT,),
    checklist_ref="4.5",
)
def scr_reflection_load(ctx: CheckContext) -> CheckOutcome:
    """Collect reflection/interop sinks; escalate if fed by decode/download."""
    matches, raw = cm.scan_script(ctx, pt.REFLECTION)
    evidence = []
    escalated = False
    for m in cm.dedupe(matches):
        fed = (
            m.pattern_id != "SCR_REF_VALLOC"
            and pt.REFLECTION_SOURCE.search(cm.match_window(raw, m)) is not None
        )
        escalated |= fed
        evidence.append(cm.match_evidence(ctx, m, raw, raises=fed))
    return cm.outcome(
        evidence,
        default=Severity.MEDIUM,
        severity=Severity.HIGH if escalated else None,
        reason="loaded bytes come from base64 decoding or a download" if escalated else None,
        patterns_evaluated=len(pt.REFLECTION),
    )
