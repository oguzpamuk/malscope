"""LNK-002: Command-line argument padding (CVE-2025-9491 / ZDI-CAN-25373) (catalog 8.11).

What/why: ``COMMAND_LINE_ARGUMENTS`` starting with >= 64 consecutive
whitespace characters (0x20, 0x09, 0x0A-0x0D), or arguments >= 260 characters
with >= 50 % whitespace. The padding has no purpose other than hiding the
command in Explorer's Properties dialog.

Severity: high; critical when the target is also a LOLBin (same artifact's
LNK-001 field) - "LNK padding + LOLBin" is intent evidence (CL 10.1).

FP: very low.
"""

from __future__ import annotations

from malscope.checks.lnk import _common as lk
from malscope.checks.lnk import _patterns as pt
from malscope.checks.scr import _common as cm
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import EvidenceForm, EvidenceKind, ScoreCategory, Severity
from malscope.core.modelkeys import LNK
from malscope.core.models import Evidence


@check(
    id="LNK-002",
    slug="LNK.ARGS.PADDING",
    title="Shortcut argument whitespace padding",
    description=(
        "The shortcut arguments are padded with whitespace to hide the real command in the "
        "Properties dialog (CVE-2025-9491 / ZDI-CAN-25373). Critical when the target is a "
        "LOLBin. CL 4.10, 9.2."
    ),
    recommendation="Read the command after the padding (cmdline child); treat as malicious.",
    applies_to=("lnk",),
    default_severity=Severity.HIGH,
    score_category=ScoreCategory.DELIVERY,
    rule_ref="11.3/delivery/double_ext_rtlo_icon",
    attack=("T1027", "T1036"),
    models=(LNK,),
    checklist_ref="4.10, 9.2",
    params={"min_leading_pad": 64, "min_length": 260, "min_ws_ratio": 0.5},
)
def lnk_argument_padding(ctx: CheckContext) -> CheckOutcome:
    """Measure leading padding and whitespace ratio of the arguments."""
    lnk = ctx.model(LNK)
    args = lnk.arguments or ""
    lead_m = pt.LEADING_PAD.match(args)
    lead = len(lead_m.group(0)) if lead_m else 0
    ws = sum(ch in pt.PAD_CHARS for ch in args)
    ratio = ws / len(args) if args else 0.0
    padded = lead >= ctx.param("min_leading_pad", 64) or (
        len(args) >= ctx.param("min_length", 260) and ratio >= ctx.param("min_ws_ratio", 0.5)
    )
    if not padded:
        return CheckOutcome.passed()
    lol = lk.lolbin_target(lnk)
    evidence = [
        cm.metric_evidence(
            f"leading_padding={lead} length={len(args)} whitespace_ratio={ratio:.2f}"
        ),
        Evidence(
            form=EvidenceForm.FIELD,
            value="LNK.COMMAND_LINE_ARGUMENTS(after padding)=" + args.lstrip(pt.PAD_CHARS)[:120],
            kind=EvidenceKind.STATIC_STRUCTURE,
        ),
    ]
    if lol:
        evidence.append(lk.lnk_field(lol[0], lol[1], raises=True))
    return cm.outcome(
        evidence,
        default=Severity.HIGH,
        severity=Severity.CRITICAL if lol else None,
        reason="argument padding combined with a LOLBin target" if lol else None,
    )
