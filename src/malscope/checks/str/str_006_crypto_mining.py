"""STR-006: Crypto-mining indicators (catalog 8.2).

What: ``stratum+(tcp|ssl|tls)://`` pool URLs, ``xmrig``, ``--donate-level``,
``"algo": "rx/0"|"cn/r"``, well-known Monero pool hosts and Monero addresses
(``4[0-9AB]`` + 93 base58 chars).

Why: resource hijacking (cryptojacking); a stratum URL is explicit miner
configuration (CL 4.3).

Severity: medium; high when a ``stratum+`` URL is present.

FP: low (user-installed miners = PUA context).
"""

from __future__ import annotations

from malscope.checks.gen._base import finish
from malscope.checks.gen._text import hit_evidence, search_all, text_index
from malscope.checks.str import _patterns as sp
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import ScoreCategory, Severity
from malscope.core.modelkeys import TEXT


@check(
    id="STR-006",
    title="Cryptocurrency mining indicators",
    description=(
        "Miner configuration or pool artefacts indicate a cryptojacking capability (CL 4.3)."
    ),
    recommendation="Look for the miner binary and its persistence; block the pool hosts.",
    applies_to=("*",),
    default_severity=Severity.MEDIUM,
    score_category=ScoreCategory.CAPABILITY,
    attack=("T1496",),
    models=(TEXT,),
    checklist_ref="4.3",
)
def str_crypto_mining(ctx: CheckContext) -> CheckOutcome:
    """Hit on miner indicators; escalate on a stratum URL."""
    idx = text_index(ctx.model(TEXT))
    evidence = []
    escalate = False
    for h in search_all(idx, sp.MINER, ctx):
        raises = h.pattern_id == sp.STRATUM.id
        escalate |= raises
        evidence.append(hit_evidence(idx, h, ctx, raises=raises))
    return finish(
        evidence,
        severity=Severity.HIGH if escalate else None,
        reason="stratum mining pool URL present" if escalate else None,
    )
