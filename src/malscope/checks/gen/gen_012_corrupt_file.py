"""GEN-012: Corrupt or truncated file (catalog 8.1, PRD FR-22).

What: the real type was recognised by magic but the type-specific analyzer
failed (``ctx.features.parse_errors``: analyzer -> short error), or a critical
structure is inconsistent: a PE section whose raw data extends past the end of
the file. The first 200 characters of each parser message are evidence.
Dependent checks are reported as ``skipped:parse_failed`` by the engine.

Why: broken structure can mean a partial download or deliberate parser
confusion; it narrows the analysis scope and must be visible.

Severity: low.

FP: medium (truncated downloads, carved files).
"""

from __future__ import annotations

from malscope.checks.gen._base import ev, finish
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import EvidenceForm, LocationKind, ScoreCategory, Severity
from malscope.core.filetypes import GROUPS
from malscope.core.modelkeys import PE


@check(
    id="GEN-012",
    title="File is corrupt or truncated",
    description=(
        "The content was recognised by its magic but its parser failed or a critical "
        "structure is inconsistent; analysis coverage is reduced (CL 3.3, PRD FR-22)."
    ),
    recommendation=(
        "Check whether the file is complete; deliberately malformed structures may hide "
        "content from parsers - review dependent skipped checks."
    ),
    applies_to=("*",),
    default_severity=Severity.LOW,
    score_category=ScoreCategory.STRUCTURE,
    checklist_ref="3.3",
)
def gen_corrupt_file(ctx: CheckContext) -> CheckOutcome:
    """Hit on analyzer parse errors or PE sections beyond the end of file."""
    evidence = [
        ev(EvidenceForm.FIELD, f"{name}: {message[:200]}")
        for name, message in sorted(ctx.features.parse_errors.items())
    ]
    if ctx.real_type in GROUPS["pe_group"]:
        pe = ctx.try_model(PE)
        for sec in pe.sections if pe is not None else ():
            end = sec.raw_offset + sec.raw_size
            if sec.raw_size and end > ctx.data.size:
                evidence.append(
                    ev(
                        EvidenceForm.SECTION,
                        f"section {sec.name} raw data ends at 0x{end:x} beyond file size "
                        f"0x{ctx.data.size:x}",
                        section=sec.name,
                        offset=sec.raw_offset,
                        loc=LocationKind.PE_SECTION,
                    )
                )
    return finish(evidence)
