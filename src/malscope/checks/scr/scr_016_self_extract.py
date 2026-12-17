"""SCR-016: Self-extracting payload (script reads its own file) (catalog 8.12).

What/why: BAT ``%~f0``/``%0`` with ``findstr``/``more +N``/``type``/``certutil
-decode``; PowerShell ``$MyInvocation.MyCommand.Path``/``$PSCommandPath`` with
``Get-Content``/``ReadAllBytes``/``-Tail``; VBS ``WScript.ScriptFullName`` with
``OpenTextFile``; LNK command lines reading ``.lnk`` with ``findstr`` etc.;
or a ``:payload``/``::`` marker followed by >= 1 KB of base64.

Severity: medium; high when the script also decodes or executes
(``certutil -decode``, ``FromBase64String``, ``iex``, ``Execute``, ``start``).

FP: low-medium - some installer BAT files.
"""

from __future__ import annotations

from malscope.checks.scr import _common as cm
from malscope.checks.scr import _patterns as pt
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import ScoreCategory, Severity
from malscope.core.modelkeys import SCRIPT


@check(
    id="SCR-016",
    slug="SCR.OBFUSCATION.SELF_EXTRACT",
    title="Script extracts a payload from its own file",
    description=(
        "The script reads its own file (or the launching .lnk) to carve an embedded stage, or "
        "carries a marker followed by a large base64 block. Escalated when combined with "
        "decoding or execution. CL 4.5, 4.10."
    ),
    recommendation="Carve the embedded stage statically and analyse it as a child artifact.",
    applies_to=("script_real", "cmdline"),
    default_severity=Severity.MEDIUM,
    score_category=ScoreCategory.CAPABILITY,
    rule_ref="11.3/capability/layered_obfuscation",
    attack=("T1027.009", "T1140"),
    models=(SCRIPT,),
    checklist_ref="4.5, 4.10",
)
def scr_self_extract(ctx: CheckContext) -> CheckOutcome:
    """Collect self-read patterns; escalate with decode/execute."""
    matches, raw = cm.scan_script(ctx, pt.SELF_EXTRACT)
    text = cm.bounded(raw)
    for marker in pt.SELF_MARKER.finditer(text):
        ctx.budget.check()
        blob = pt.B64_RUN_1K.match(text, marker.end() + 1)
        if blob:
            matches.append(
                cm.Match(
                    "SCR_SELF_MARKER_B64",
                    marker.group(0) + f" + {len(blob.group(0))} chars base64",
                    marker.start(),
                )
            )
            break
    if not matches:
        return CheckOutcome.passed(patterns_evaluated=len(pt.SELF_EXTRACT) + 1)
    dec = pt.SELF_DECODE_EXEC.search(text)
    evidence = [cm.match_evidence(ctx, m, raw) for m in cm.dedupe(matches)]
    if dec:
        evidence.append(
            cm.match_evidence(
                ctx, cm.Match("SCR_SELF_DECODE_EXEC", dec.group(0), dec.start()), raw, raises=True
            )
        )
    return cm.outcome(
        evidence,
        default=Severity.MEDIUM,
        severity=Severity.HIGH if dec else None,
        reason="carved stage is decoded or executed" if dec else None,
        patterns_evaluated=len(pt.SELF_EXTRACT) + 1,
    )
