"""STR-003: Tunnel, dynamic DNS or risky TLD (catalog 8.2).

What: host names ending in the ``IOC_TUNNEL_DDNS`` suffix list (``ngrok.io``,
``ngrok-free.app``, ``trycloudflare.com``, ``serveo.net``, ``localhost.run``,
``loca.lt``, ``duckdns.org``, ``no-ip.*``, ``ddns.net``, ``hopto.org``,
``zapto.org``, ``sytes.net``, ``myftp.biz``, ``portmap.io``, ``playit.gg``),
plus domains whose TLD is in the configurable ``risky_tlds`` parameter
(default empty; organisations fill it).

Why: temporary tunnels and dynamic DNS are favoured by actors without stable
infrastructure (CL 7.2).

Severity: medium.

FP: medium (developer and home-user tooling).
"""

from __future__ import annotations

from malscope.checks.gen._base import finish
from malscope.checks.gen._text import hit_evidence, search_all, text_index
from malscope.checks.str import _patterns as sp
from malscope.checks.str._common import refang
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import ScoreCategory, Severity
from malscope.core.modelkeys import TEXT


@check(
    id="STR-003",
    title="Tunnel, dynamic DNS or risky TLD host",
    description=(
        "A host name belongs to a tunnelling or dynamic DNS service (or a configured risky "
        "TLD), commonly used for short-lived attacker infrastructure (CL 7.2)."
    ),
    recommendation="Block or monitor the host; check related network IOCs.",
    applies_to=("*",),
    default_severity=Severity.MEDIUM,
    score_category=ScoreCategory.CAPABILITY,
    attack=("T1568", "T1572"),
    models=(TEXT,),
    checklist_ref="7.2",
    params={"risky_tlds": ()},
)
def str_tunnel_ddns(ctx: CheckContext) -> CheckOutcome:
    """Hit on tunnel/DDNS suffixes and configured risky TLDs."""
    idx = text_index(ctx.model(TEXT))
    evidence = [
        hit_evidence(idx, h, ctx, value=refang(h.value).lower())
        for h in search_all(idx, (sp.TUNNEL_DDNS,), ctx)
    ]
    raw = ctx.settings.params.get(ctx.check_id or "STR-003", {}).get("risky_tlds", ())
    risky = {str(t).lower().lstrip(".") for t in raw} if isinstance(raw, list | tuple) else set()
    if risky:
        for h in search_all(idx, (sp.DOMAIN,), ctx):
            dom = refang(h.value).lower()
            if dom.rsplit(".", 1)[-1] in risky:
                evidence.append(hit_evidence(idx, h, ctx, value=dom))
    return finish(evidence)
