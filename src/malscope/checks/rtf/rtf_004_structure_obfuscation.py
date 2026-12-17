r"""RTF-004: RTF structure obfuscation (catalog 8.8).

What/why: at least two of (a) header ``{\\rt`` but not ``{\\rtf1``; (b) group
depth >= 100; (c) >= 20 control words/whitespace interleaved in ``\\objdata``
hex; (d) ``\\binN`` raw binary; (e) >= 30 % unknown control words; (f) ``%PDF``
/ ``MZ`` in hex of ignorable ``\\*`` destinations. Parser differences are
exploited to bypass filters.

Severity: medium.

FP: low-medium.
"""

from __future__ import annotations

from malscope.checks.rtf import _patterns as pt
from malscope.checks.scr import _common as cm
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import ScoreCategory, Severity
from malscope.core.modelkeys import RTF


@check(
    id="RTF-004",
    slug="RTF.STRUCTURE.OBFUSCATION",
    title="RTF structure obfuscation",
    description=(
        "The RTF combines parser-confusing structures (malformed header, very deep groups, "
        "noisy objdata hex, \\bin runs, many unknown control words, magics in ignorable "
        "groups); at least two indicators are required. CL 4.7."
    ),
    recommendation="Re-parse with an alternative RTF parser and compare the objects found.",
    applies_to=("rtf",),
    default_severity=Severity.MEDIUM,
    score_category=ScoreCategory.CAPABILITY,
    rule_ref="11.3/capability/layered_obfuscation",
    dedup_key="obfuscation",
    attack=("T1027",),
    models=(RTF,),
    checklist_ref="4.7",
    params={"min_indicators": pt.MIN_INDICATORS},
)
def rtf_structure_obfuscation(ctx: CheckContext) -> CheckOutcome:
    """Count structural obfuscation indicators."""
    rtf = ctx.model(RTF)
    ind: list[str] = []
    variant = rtf.header_variant.lstrip("{\\").lower()
    if not variant.startswith("rtf1"):
        ind.append(f"(a) header_variant={rtf.header_variant!r}")
    if rtf.max_group_depth >= pt.DEEP_GROUPS:
        ind.append(f"(b) max_group_depth={rtf.max_group_depth}")
    noise = max((o.hex_noise for o in rtf.objects), default=0)
    if noise >= pt.HEX_NOISE:
        ind.append(f"(c) objdata_hex_noise={noise}")
    if rtf.bin_count > 0:
        ind.append(f"(d) bin_runs={rtf.bin_count}")
    if (
        rtf.control_word_total
        and rtf.unknown_control_words / rtf.control_word_total >= pt.UNKNOWN_RATIO
    ):
        ind.append(
            f"(e) unknown_control_words={rtf.unknown_control_words}/{rtf.control_word_total}"
        )
    if rtf.ignorable_magics:
        ind.append("(f) magics_in_ignorable_groups=" + ",".join(rtf.ignorable_magics))
    if len(ind) < ctx.param("min_indicators", pt.MIN_INDICATORS):
        return CheckOutcome.passed()
    return cm.outcome([cm.metric_evidence(i) for i in ind], default=Severity.MEDIUM)
