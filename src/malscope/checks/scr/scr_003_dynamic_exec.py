"""SCR-003: Dynamic code execution (IEX / eval / Execute) (catalog 8.12).

What/why: executing code built at run time (``IEX``, ``Invoke-Expression``,
``[ScriptBlock]::Create``, VBS ``Execute``, JS ``eval``/``new Function``,
Python ``exec``) is the basis of layered obfuscation.

Severity: medium; high when the same expression (line window <= 400 chars)
also contains a network or decode source (``DownloadString``,
``FromBase64String``, ``atob``, ``unescape``, ``responseText``).

FP: medium - JS frameworks and template engines use ``new Function``.
"""

from __future__ import annotations

from malscope.checks.scr import _common as cm
from malscope.checks.scr import _patterns as pt
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import ScoreCategory, Severity
from malscope.core.modelkeys import SCRIPT

_PATTERNS = {**pt.DYNAMIC_EXEC, "SCR_DYN_EVAL": pt.DYNAMIC_EVAL}


@check(
    id="SCR-003",
    slug="SCR.EXEC.DYNAMIC_CODE",
    title="Dynamic code execution (IEX/eval/Execute)",
    description=(
        "The script executes code built at run time (IEX, Invoke-Expression, ScriptBlock, "
        "Execute, eval, new Function, exec). Escalated to high when the argument comes from "
        "a download or decode call in the same expression. CL 4.5."
    ),
    recommendation="Deobfuscate statically (normalized text, decoded children); do not run it.",
    # "text": short scripts below the language threshold (ANL-03).
    applies_to=("script_group", "text"),
    default_severity=Severity.MEDIUM,
    score_category=ScoreCategory.CAPABILITY,
    rule_ref="11.3/capability/layered_obfuscation",
    dedup_key="obfuscation",
    attack=("T1059", "T1027"),
    models=(SCRIPT,),
    checklist_ref="4.5",
)
def scr_dynamic_exec(ctx: CheckContext) -> CheckOutcome:
    """Collect dynamic execution sinks; escalate if fed by download/decode."""
    matches, raw = cm.scan_script(ctx, _PATTERNS)
    evidence = []
    escalated = False
    for m in cm.dedupe(matches):
        fed = pt.DYNAMIC_SOURCE.search(cm.match_window(raw, m)) is not None
        escalated |= fed
        evidence.append(cm.match_evidence(ctx, m, raw, raises=fed))
    return cm.outcome(
        evidence,
        default=Severity.MEDIUM,
        severity=Severity.HIGH if escalated else None,
        reason=(
            "dynamic execution argument comes from a download/decode call" if escalated else None
        ),
        patterns_evaluated=len(_PATTERNS),
    )
