"""STR-002: URL pointing directly to an IP address (catalog 8.2).

What: ``http(s)://`` followed by an external IPv4/IPv6 address (RFC1918,
loopback, link-local excluded) and an optional port. Decimal
(``http://3232235777/``) and hex (``http://0xC0A80001/``) host forms are
converted and flagged as "obfuscated IP" in the evidence.

Why: legitimate software usually uses domains; IP URLs are common for staging
and C2 (CL 7.1).

Severity: medium.

FP: medium (licence servers, internal tools, IoT firmware).
"""

from __future__ import annotations

import re

from malscope.checks.gen._base import finish
from malscope.checks.gen._text import hit_evidence, search_all, text_index
from malscope.checks.str import _patterns as sp
from malscope.checks.str._common import is_external_ip, refang
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import ScoreCategory, Severity
from malscope.core.modelkeys import TEXT

_HOST = re.compile(r"://(\[[^\]]{2,45}\]|[^/:?#\s]{1,64})", re.IGNORECASE)


def parse_host(url: str) -> tuple[str | int | None, bool]:
    """Return ``(address, obfuscated)`` for the URL host, or ``(None, False)``."""
    m = _HOST.search(url)
    if m is None:
        return None, False
    host = m.group(1).strip("[]")
    if host.lower().startswith("0x"):
        try:
            return int(host, 16), True
        except ValueError:
            return None, False
    if host.isdigit():
        value = int(host)
        return (value, True) if value < 1 << 32 else (None, False)
    return host, False


@check(
    id="STR-002",
    title="URL points directly to an IP address",
    description=(
        "A URL uses a public IP address instead of a domain name, which is typical for "
        "staging servers and command-and-control (CL 7.1)."
    ),
    recommendation="Treat the address as a network IOC; check it in threat intelligence.",
    applies_to=("*",),
    default_severity=Severity.MEDIUM,
    score_category=ScoreCategory.CAPABILITY,
    attack=("T1071.001",),
    models=(TEXT,),
    checklist_ref="7.1",
)
def str_ip_url(ctx: CheckContext) -> CheckOutcome:
    """Hit on URLs whose host is an external IP (plain or obfuscated)."""
    idx = text_index(ctx.model(TEXT))
    evidence = []
    for h in search_all(idx, (sp.IP_URL,), ctx):
        url = refang(h.value)
        host, obfuscated = parse_host(url)
        if host is None or not is_external_ip(host):
            continue
        value = f"{url} (obfuscated IP)" if obfuscated else url
        evidence.append(hit_evidence(idx, h, ctx, value=value))
    return finish(evidence)
