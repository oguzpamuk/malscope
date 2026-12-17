r"""GEN-016: Encoded PE signature (base64 / reversed base64 / hex / decimal text) (catalog 8.1).

What: well-known encodings of a PE start are searched in the text view (ASCII
and UTF-16LE strings are both part of it): base64 ``TVqQAAMAAAAEAAAA``,
``TVpQAAIAAAAEAA8A``, ``TVoAAAAAAAAAAAAA``, generic ``TVq[A-Za-z0-9+/]{10}``;
reversed base64 ``AAAAEAAAAMAAQqVT``; hex ``4D5A90000300000004000000`` with
spaces, ``0x``/``\x`` and commas tolerated; decimal ``77,90,144,0,3,0``.

Why: a PE encoded as text inside a script, document or data file is a dropper
indicator; legitimate use is very rare (CL 3.5, 4.27).

Severity: high.

FP: low (some software distribution scripts and test vectors).
"""

from __future__ import annotations

from malscope.checks.gen._base import finish
from malscope.checks.gen._patterns import ENCODED_PE, encoded_pe_value
from malscope.checks.gen._text import hit_evidence, search_all, text_index
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import ScoreCategory, Severity
from malscope.core.modelkeys import TEXT

_LABELS = {pat.id: label for label, pat in ENCODED_PE}


@check(
    id="GEN-016",
    title="Encoded PE header in text (base64, reversed base64, hex or decimal)",
    description=(
        "A text encoding of the DOS/PE header was found, i.e. an executable is carried as "
        "text inside the artifact (CL 3.5, 4.27)."
    ),
    recommendation="Decode the blob at the reported offset and analyse the resulting PE.",
    applies_to=("*",),
    default_severity=Severity.HIGH,
    score_category=ScoreCategory.CAPABILITY,
    dedup_key="embedded_pe",
    attack=("T1027.013", "T1140"),
    models=(TEXT,),
    checklist_ref="3.5, 4.27",
)
def gen_encoded_pe(ctx: CheckContext) -> CheckOutcome:
    """Hit on any encoded PE header pattern (overlapping variants reported once)."""
    idx = text_index(ctx.model(TEXT))
    pats = [p for _, p in ENCODED_PE]
    seen: set[int] = set()
    evidence = []
    for h in search_all(idx, pats, ctx):
        if h.pos in seen:
            continue
        seen.add(h.pos)
        value = encoded_pe_value(_LABELS[h.pattern_id], h.value)
        evidence.append(hit_evidence(idx, h, ctx, value=value))
    return finish(evidence, metrics={"patterns_evaluated": len(pats)})
