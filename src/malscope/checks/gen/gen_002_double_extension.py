r"""GEN-002: Double extension (catalog 8.1).

What: matches ``\.(pdf|docx?|...)[\s._-]*\.(\w{2,5})$`` against the original
file name (archive/ISO entries use their entry name). A document extension
followed by a different final extension is a hit; ``.tar.gz``-style pairs are
allow-listed.

Why: names such as ``invoice.pdf.exe`` target Windows' default "hide known
extensions" setting (CL 3.2).

Severity: medium; high when the final extension is in ``EXEC_EXT``.

FP: low - ``report.pdf.zip`` / ``backup.tar.gz`` style names stay medium or are
allow-listed.
"""

from __future__ import annotations

from typing import Final

from malscope.checks.gen._base import ev, finish
from malscope.checks.gen._magic import EXEC_EXT
from malscope.checks.gen._names import DOC_EXT, SYNTHETIC_NAME_DETAIL, name_is_synthetic, raw_name
from malscope.checks.gen._patterns import DOUBLE_EXT
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import EvidenceForm, ScoreCategory, Severity

#: Benign compound extensions (penultimate, last).
ALLOWLIST: Final = frozenset({(".tar", ".gz"), (".tar", ".bz2"), (".tar", ".xz")})


@check(
    id="GEN-002",
    title="File name has a double extension",
    description=(
        "A document-like extension is followed by a different final extension, a classic "
        "trick against hidden-extension defaults (CL 3.2)."
    ),
    recommendation=(
        "Check the real type; if the final extension is executable, treat the file as a "
        "delivery lure and analyse it in isolation."
    ),
    applies_to=("*",),
    default_severity=Severity.MEDIUM,
    score_category=ScoreCategory.DELIVERY,
    rule_ref="11.3/delivery/double_ext_rtlo_icon",
    attack=("T1036.007",),
    checklist_ref="3.2",
)
def gen_double_extension(ctx: CheckContext) -> CheckOutcome:
    """Hit on ``<doc ext><filler>.<other ext>`` at the end of the name."""
    if name_is_synthetic(ctx):  # ANL-02: never on pipeline-made names
        return CheckOutcome.not_applicable(SYNTHETIC_NAME_DETAIL)
    name = raw_name(ctx)[-1024:]
    m = DOUBLE_EXT.search(name)
    if m is None:
        return CheckOutcome.passed()
    first = "." + m.group(1).lower()
    last = "." + m.group(2).lower()
    if first == last or first not in DOC_EXT or (first, last) in ALLOWLIST:
        return CheckOutcome.passed()
    escalate = last in EXEC_EXT
    return finish(
        [
            ev(
                EvidenceForm.FIELD,
                f"name ends with {first} ... {last}: {name[-96:]}",
                pattern_id=DOUBLE_EXT.id,
                raises=escalate,
            )
        ],
        severity=Severity.HIGH if escalate else None,
        reason=f"final extension {last} is executable" if escalate else None,
    )
