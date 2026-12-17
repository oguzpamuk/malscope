"""STR-008: Tor ``.onion`` address (catalog 8.2).

What: v3 (56 base32 chars) or v2 (16 chars) ``.onion`` host names.

Why: seen in ransom notes, C2 and exfiltration infrastructure (CL 7.1).

Severity: medium.

FP: low (Tor clients, privacy tools).
"""

from __future__ import annotations

from malscope.checks.gen._base import finish
from malscope.checks.str import _patterns as sp
from malscope.checks.str._common import pattern_evidence
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import ScoreCategory, Severity
from malscope.core.modelkeys import TEXT


@check(
    id="STR-008",
    title="Tor .onion address",
    description="A Tor hidden-service address is embedded in the artifact (CL 7.1).",
    recommendation="Record the address as IOC; check for ransom-note or C2 context.",
    applies_to=("*",),
    default_severity=Severity.MEDIUM,
    score_category=ScoreCategory.CAPABILITY,
    attack=("T1090.003",),
    models=(TEXT,),
    checklist_ref="7.1",
)
def str_onion(ctx: CheckContext) -> CheckOutcome:
    """Hit on any onion address."""
    _, evidence, _ = pattern_evidence(ctx, (sp.ONION,))
    return finish(evidence)
