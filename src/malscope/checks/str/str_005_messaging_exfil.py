r"""STR-005: Messaging-based exfiltration channel - Telegram/Discord/Slack (catalog 8.2).

What: Telegram bot tokens (``\d{8,10}:AA[A-Za-z0-9_-]{33}``) or
``api.telegram.org/bot``; Discord webhooks
(``discord(app).com/api/webhooks/<id>/<token>``); Slack webhooks
(``hooks.slack.com/services/T../B../<24>``). The secret part is masked in the
evidence (``<secret:46>``); kind and location are kept.

Why: the most common exfiltration channel of stealers and phishing kits; an
embedded bot token rarely has a legitimate explanation (CL 7.1, 4.21).

Severity: high.

FP: low-medium (legitimate notification automation scripts).
"""

from __future__ import annotations

from malscope.checks.gen._base import finish
from malscope.checks.gen._text import hit_evidence, search_all, text_index
from malscope.checks.str import _patterns as sp
from malscope.checks.str._common import secret_value
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import ScoreCategory, Severity
from malscope.core.modelkeys import TEXT


@check(
    id="STR-005",
    title="Messaging-based exfiltration channel (bot token or webhook)",
    description=(
        "A Telegram bot token/API path or a Discord/Slack webhook is embedded, the typical "
        "exfiltration channel of stealers and phishing kits (CL 7.1, 4.21)."
    ),
    recommendation=(
        "Report the token/webhook to the platform for takedown; treat the artifact as a "
        "probable stealer component."
    ),
    applies_to=("*",),
    default_severity=Severity.HIGH,
    score_category=ScoreCategory.CAPABILITY,
    rule_ref="11.3/capability/credential_theft",
    dedup_key="exfil_channel",
    attack=("T1567", "T1102.002"),
    models=(TEXT,),
    checklist_ref="7.1, 4.21",
)
def str_messaging_exfil(ctx: CheckContext) -> CheckOutcome:
    """Hit on bot tokens and webhooks (secrets masked)."""
    idx = text_index(ctx.model(TEXT))
    return finish(
        hit_evidence(idx, h, ctx, value=secret_value(h.pattern_id, h.value))
        for h in search_all(idx, sp.EXFIL_TOKENS, ctx)
    )
