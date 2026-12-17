"""STR-020: Ransom note indicators (catalog 8.2).

What: at least two indicator classes within the same 4 KB window: (a) phrases
(``your files have been encrypted``, ``decryption tool/key``, ``do not rename
files``), (b) payment (``bitcoin``, ``BTC``, ``monero``, ``XMR``, BTC
addresses), (c) contact (``.onion``, ``tox id``, ``@onionmail|proton|tutanota``),
(d) note file names (``README|HOW_TO|RESTORE|DECRYPT*.txt|html|hta``).

Why: a binary or script carrying ransom-note text has almost no legitimate
explanation (CL 6.9 CP-6).

Severity: high.

FP: low (security reports and training documents - typically pdf/ooxml, where
the context is noted in the description).
"""

from __future__ import annotations

from malscope.checks.gen._base import finish
from malscope.checks.gen._text import hit_evidence, text_index
from malscope.checks.str._common import ransom_note_hits
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import ScoreCategory, Severity
from malscope.core.filetypes import FileType
from malscope.core.modelkeys import TEXT


@check(
    id="STR-020",
    title="Ransom note indicators",
    description=(
        "Ransom-note phrases, payment, contact and note-file indicators occur together, "
        "which indicates ransomware (CL 6.9 CP-6)."
    ),
    recommendation="Treat as ransomware; isolate affected hosts and preserve evidence.",
    applies_to=("*",),
    default_severity=Severity.HIGH,
    score_category=ScoreCategory.CAPABILITY,
    rule_ref="11.3/capability/ransomware_logic",
    dedup_key="ransomware",
    attack=("T1486",),
    models=(TEXT,),
    checklist_ref="6.9 CP-6",
)
def str_ransom_note(ctx: CheckContext) -> CheckOutcome:
    """Hit when >= 2 indicator classes share a 4 KB window."""
    idx = text_index(ctx.model(TEXT))
    tagged = ransom_note_hits(idx, ctx)
    doc = ctx.real_type in (FileType.PDF, FileType.OOXML, FileType.OLE_OFFICE)
    detail = (
        "Document type: could also be a security report quoting a ransom note." if doc else None
    )
    return finish(
        (hit_evidence(idx, h, ctx) for _, h in tagged),
        detail=detail if tagged else None,
    )
