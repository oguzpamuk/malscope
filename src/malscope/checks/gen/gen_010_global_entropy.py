"""GEN-010: High global entropy (catalog 8.1).

What: Shannon entropy (bits/byte) of the whole artifact. Thresholds:
``pe_group``/``elf``/``unknown`` and other binaries >= 7.2, text/script
types >= 5.8 (base64-heavy text is about 6.0). Files under 1 KB pass.
Compressed containers (zip, ooxml, apk, jar, gzip, 7z, rar, cab, image, pdf)
are not applicable. Artifacts above 32 MB are measured on 256 evenly spaced
128 KB samples (deterministic).

Why: compression or encryption indicator; weak on its own (CL 3.4).

Severity: low.

FP: medium (legitimate files containing compressed data).
"""

from __future__ import annotations

from typing import Final

from malscope.checks.gen._base import entropy_sampled, ev, finish
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import EvidenceForm, ScoreCategory, Severity
from malscope.core.filetypes import GROUPS, FileType

_TEXT_TYPES: Final = (
    GROUPS["script_group"]
    | GROUPS["markup"]
    | GROUPS["winshortcut"]
    | {FileType.TEXT, FileType.VBA_SOURCE, FileType.EML, FileType.RTF}
)


@check(
    id="GEN-010",
    title="High global entropy",
    description=(
        "The byte entropy of the whole artifact is above the type-specific threshold, "
        "which indicates compressed or encrypted content (CL 3.4)."
    ),
    recommendation="Look for packer or encoding artefacts (PE-001/PE-003, GEN-016/GEN-017).",
    applies_to=(
        "*",
        "!zip",
        "!ooxml",
        "!apk",
        "!jar",
        "!gzip",
        "!7z",
        "!rar",
        "!cab",
        "!image",
        "!pdf",
    ),
    default_severity=Severity.LOW,
    score_category=ScoreCategory.STRUCTURE,
    attack=("T1027",),
    checklist_ref="3.4",
    params={"binary_threshold": 7.2, "text_threshold": 5.8, "min_size": 1024},
)
def gen_global_entropy(ctx: CheckContext) -> CheckOutcome:
    """Hit if the (sampled) global entropy reaches the type threshold."""
    if ctx.data.size < ctx.param("min_size", 1024):
        return CheckOutcome.passed()
    textual = ctx.real_type in _TEXT_TYPES
    threshold = ctx.param(
        "text_threshold" if textual else "binary_threshold", 5.8 if textual else 7.2
    )
    value, measured = entropy_sampled(ctx.data, budget=ctx.budget)
    if value < threshold:
        return CheckOutcome.passed(bytes_measured=measured)
    return finish(
        [
            ev(
                EvidenceForm.METRIC,
                f"entropy={value:.2f} threshold={threshold:.1f} bytes={measured}",
            )
        ],
        metrics={"bytes_measured": measured},
    )
