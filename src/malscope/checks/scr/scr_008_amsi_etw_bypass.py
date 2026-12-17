"""SCR-008: AMSI / ETW / script-logging bypass strings (catalog 8.12).

What/why: ``AmsiUtils``, ``amsiInitFailed``, ``AmsiScanBuffer``,
``EtwEventWrite``, ``PSEtwLogProvider``, ``cachedGroupPolicySettings``,
``EnableScriptBlockLogging ... 0``, ``amsi.dll`` together with
``VirtualProtect``/``GetProcAddress`` and ``ScriptBlockLogging`` together with
``SetValue``. Split spellings are joined by normalization.

Severity: critical - in a script these strings only serve to disable security
telemetry (CL 10.1 high-value technique).

FP: low - security research / red team scripts.
"""

from __future__ import annotations

from malscope.checks.scr import _common as cm
from malscope.checks.scr import _patterns as pt
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import ScoreCategory, Severity
from malscope.core.modelkeys import SCRIPT


@check(
    id="SCR-008",
    slug="SCR.EVASION.AMSI_ETW",
    title="AMSI/ETW/script logging bypass strings",
    description=(
        "The script references AMSI, ETW or script-block-logging internals used to disable "
        "security telemetry (AmsiUtils, amsiInitFailed, AmsiScanBuffer, EtwEventWrite, "
        "cachedGroupPolicySettings). CL 4.5, 6.5 AA-9."
    ),
    recommendation="Treat as defense evasion; escalate and review what runs after the bypass.",
    # "text": short scripts below the language threshold (ANL-03).
    applies_to=("script_real", "cmdline", "text"),
    default_severity=Severity.CRITICAL,
    score_category=ScoreCategory.CAPABILITY,
    rule_ref="11.3/capability/anti_analysis",
    dedup_key="defense_tamper",
    attack=("T1562.001",),
    models=(SCRIPT,),
    checklist_ref="4.5, 6.5 AA-9",
)
def scr_amsi_etw_bypass(ctx: CheckContext) -> CheckOutcome:
    """Collect bypass strings and required co-occurrences."""
    matches, raw = cm.scan_script(ctx, pt.AMSI_ETW)
    _, norm = cm.script_texts(ctx)
    full = cm.bounded(raw + "\n" + norm)
    for pid, a, b in (
        ("SCR_AMSI_DLL_PATCH", pt.AMSI_DLL, pt.AMSI_DLL_HELPER),
        ("SCR_LOG_SBL_SET", pt.SBL, pt.SBL_SET),
    ):
        ma, mb = a.search(full), b.search(full)
        if ma and mb:
            off = ma.start() if ma.start() < len(raw) else None
            matches.append(cm.Match(pid, f"{ma.group(0)} + {mb.group(0)}", off, off is None))
    evidence = [cm.match_evidence(ctx, m, raw) for m in cm.dedupe(matches)]
    return cm.outcome(evidence, default=Severity.CRITICAL, patterns_evaluated=len(pt.AMSI_ETW) + 2)
