"""SCR-001: Encoded script (VBE / JSE, Microsoft Script Encoder) (catalog 8.12).

What/why: the Script Encoder (``#@~^XXXXXX==`` ... ``==^#~@``) only hides
source code; it offers no functionality, so its presence signals intent to
conceal. The pipeline decodes the block into a ``vbs``/``js`` child; this check
reports the signature and the decoded child, if any.

Severity: medium - concealment without proof of capability; the decoded child
is analysed by the other SCR checks.

FP: low - legitimate use of the Script Encoder is rare today.
"""

from __future__ import annotations

from malscope.checks.scr import _common as cm
from malscope.checks.scr import _patterns as pt
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import ScoreCategory, Severity
from malscope.core.filetypes import FileType
from malscope.core.modelkeys import TEXT


@check(
    id="SCR-001",
    slug="SCR.ENCODED.VBE_JSE",
    title="Script Encoder encoded script (VBE/JSE)",
    description=(
        "The text contains a Microsoft Script Encoder block (#@~^...==^#~@). Script "
        "encoding only hides source code. CL 4.5."
    ),
    recommendation="Review the decoded vbs/js child artifact; treat the file as obfuscated.",
    applies_to=("script_real", "text", "unknown"),
    default_severity=Severity.MEDIUM,
    score_category=ScoreCategory.CAPABILITY,
    rule_ref="11.3/capability/layered_obfuscation",
    dedup_key="obfuscation",
    attack=("T1027.010",),
    models=(TEXT,),
    checklist_ref="4.5",
)
def scr_encoded_script(ctx: CheckContext) -> CheckOutcome:
    """Hit when an encoder start marker is followed by an end marker."""
    text = cm.bounded(ctx.model(TEXT).text)
    start = pt.ENCODED_START.search(text)
    if start is None:
        return CheckOutcome.passed(patterns_evaluated=2)
    end = pt.ENCODED_END.search(text, start.end())
    if end is None:
        return CheckOutcome.passed(patterns_evaluated=2)
    evidence = [
        cm.match_evidence(ctx, cm.Match("SCR_ENC_START", start.group(0), start.start()), text),
        cm.match_evidence(ctx, cm.Match("SCR_ENC_END", end.group(0), end.start()), text),
        cm.metric_evidence(f"encoded_block_chars={end.end() - start.start()}"),
    ]
    evidence += [
        cm.child_evidence(c) for c in ctx.children if c.real_type in (FileType.VBS, FileType.JS)
    ]
    return cm.outcome(evidence, default=Severity.MEDIUM, patterns_evaluated=2)
