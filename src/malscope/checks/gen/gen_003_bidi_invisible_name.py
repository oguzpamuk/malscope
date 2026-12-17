r"""GEN-003: Bidi override (RTLO) or invisible character in the file name (catalog 8.1).

What: hit when the original name contains U+202A-U+202E, U+2066-U+2069,
U+200B-U+200F, U+FEFF or U+00AD. Evidence shows each character as
``\u{202E}`` and the name as a viewer would see it after bidi reordering
(approximation: the run after an RLO/RLE is reversed).

Why: legitimate names practically never need these characters; RTLO makes
``fdp.exe`` render like ``exe.pdf`` (CL 3.2).

Severity: high. If the only such character is U+200F (RLM, common in Arabic or
Hebrew names) the base severity chosen for the finding is medium - this is a
choice by evidence, not a downgrade (catalog note).

FP: low (RLM in right-to-left names, handled as above).
"""

from __future__ import annotations

from typing import Final

from malscope.checks.gen._base import ev, finish
from malscope.checks.gen._names import SYNTHETIC_NAME_DETAIL, name_is_synthetic, raw_name
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import EvidenceForm, ScoreCategory, Severity

INVISIBLE: Final = frozenset(
    [*range(0x202A, 0x202F), *range(0x2066, 0x206A), *range(0x200B, 0x2010), 0xFEFF, 0x00AD]
)
_RLM: Final = 0x200F
_RTL_START: Final = frozenset({0x202E, 0x202B, 0x2067})
_POP: Final = frozenset({0x202C, 0x2069})


def visual_form(name: str) -> str:
    """Approximate the rendered name: reverse runs opened by RLO/RLE/RLI, drop controls."""
    out: list[str] = []
    run: list[str] | None = None
    for ch in name:
        cp = ord(ch)
        if cp in _RTL_START:
            if run is not None:
                out.extend(reversed(run))
            run = []
            continue
        if cp in _POP and run is not None:
            out.extend(reversed(run))
            run = None
            continue
        if cp in INVISIBLE:
            continue
        (run if run is not None else out).append(ch)
    if run is not None:
        out.extend(reversed(run))
    return "".join(out)


@check(
    id="GEN-003",
    title="File name contains a bidi override or invisible character",
    description=(
        "Right-to-left override, isolate, zero-width or soft-hyphen characters in a file "
        "name are used to fake the visible extension (CL 3.2)."
    ),
    recommendation=(
        "Compare the escaped name with the rendered name; treat the file by its real type "
        "and real final extension."
    ),
    applies_to=("*",),
    default_severity=Severity.HIGH,
    score_category=ScoreCategory.DELIVERY,
    rule_ref="11.3/delivery/double_ext_rtlo_icon",
    attack=("T1036.002",),
    checklist_ref="3.2",
)
def gen_bidi_invisible_name(ctx: CheckContext) -> CheckOutcome:
    """Hit for every invisible/bidi code point in the original name."""
    if name_is_synthetic(ctx):  # ANL-02: never on pipeline-made names
        return CheckOutcome.not_applicable(SYNTHETIC_NAME_DETAIL)
    name = raw_name(ctx)[:4096]
    found = sorted({ord(ch) for ch in name if ord(ch) in INVISIBLE})
    if not found:
        return CheckOutcome.passed()
    evidence = [ev(EvidenceForm.FIELD, f"name contains \\u{{{cp:04X}}}") for cp in found]
    evidence.append(ev(EvidenceForm.FIELD, f"rendered name: {visual_form(name)}"))
    rlm_only = found == [_RLM]
    return finish(
        evidence,
        severity=Severity.MEDIUM if rlm_only else None,
        reason="only U+200F (RLM) present, common in right-to-left names" if rlm_only else None,
    )
