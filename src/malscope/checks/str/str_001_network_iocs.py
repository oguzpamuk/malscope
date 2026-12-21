"""STR-001: Network IOCs - URL / domain / IP / e-mail (catalog 8.2).

What: URLs (``http(s)/ftp/ws(s)://``, defanged ``hxxp`` and ``[.]`` accepted),
bare domains whose TLD validates (file-extension look-alikes such as ``.exe``,
``.dll``, ``.js`` are not TLDs) and IPv4 addresses (version-like strings such
as ``6.1.7601.1`` excluded) are extracted from the text view. IOCs are
re-fanged and lower-cased; allow-listed hosts (XML namespaces, PKI/OCSP/CRL,
``ScanSettings.ioc_allowlist``), RFC1918/loopback/link-local IPs and domains
already contained in a URL are dropped. In parsed code (scripts, VBA,
inline/PDF JavaScript) a bare domain must sit in a quoted literal, so member
access such as ``sh.run`` is not a domain (ANL-19); in any type a bare
domain followed by ``=`` or ``(`` (``a.download = name`` in inline HTML
script) is a member access. In binary data (any type outside
:data:`TEXTUAL_TYPES`) a bare domain needs 8+ characters and a non-numeric
second-level label of 3+ characters (well-known short hosts such as ``t.me``
exempt). Evidence ``pattern_id`` is
``ioc.url`` / ``ioc.domain`` / ``ioc.ipv4`` / ``ioc.ipv6`` / ``ioc.email`` so
Aggregate builds the IOC
list (role ``unknown``, CL 7.3); renderers defang.

Why: context and IOC list; not a risk on its own (PRD FR-26).

Severity: info.

FP: not applicable (info).
"""

from __future__ import annotations

import re
from typing import Final
from urllib.parse import urlsplit

from malscope.checks.gen._base import finish
from malscope.checks.gen._text import Hit, hit_evidence, search_all, text_index
from malscope.checks.scr._common import CODE_TYPES
from malscope.checks.str import _patterns as sp
from malscope.checks.str._common import (
    ipv6_indicator,
    is_allowlisted,
    is_external_ip,
    refang,
    valid_tld,
)
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import ScoreCategory, Severity
from malscope.core.filetypes import GROUPS, FileType
from malscope.core.modelkeys import TEXT
from malscope.core.models import Evidence

#: Types whose text view is readable text; any other type is binary data whose
#: printable islands produce short look-alike domains (``2.eg``, ``f.cm``).
TEXTUAL_TYPES: Final = (
    GROUPS["script_group"]
    | GROUPS["markup"]
    | GROUPS["winshortcut"]
    | {FileType.TEXT, FileType.EML, FileType.RTF, FileType.VBA_SOURCE}
)
#: A bare "domain" followed by an assignment or a call is a script member access.
_MEMBER_USE: Final = re.compile(r"[ \t]{0,4}(?:=(?!=)|\()")
#: Short hosts kept in binaries despite :func:`binary_domain_ok`.
SHORT_KNOWN_HOSTS: Final = frozenset(
    {"t.me", "t.co", "x.com", "g.co", "bit.ly", "goo.gl", "is.gd", "v.gd", "cutt.ly", "rb.gy"}
)


def binary_domain_ok(domain: str) -> bool:
    """Plausibility test for a bare domain found in binary data.

    At least 8 characters and a second-level label of 3+ characters that is
    not purely numeric; well-known short hosts are exempt.
    """
    if domain in SHORT_KNOWN_HOSTS:
        return True
    labels = domain.split(".")
    sld = labels[-2] if len(labels) >= 2 else ""
    return len(domain) >= 8 and len(sld) >= 3 and not sld.isdigit()


def url_host(url: str) -> str:
    """Return the lower-cased host of a (re-fanged) URL or an empty string."""
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def in_string_literal(text: str, pos: int) -> bool:
    """True if ``pos`` is inside a quoted literal on its line (odd quote count before it)."""
    start = text.rfind("\n", 0, pos) + 1
    segment = text[max(start, pos - _LITERAL_LOOKBACK) : pos]
    return any(segment.count(q) % 2 == 1 for q in "\"'`")


#: Max characters scanned back for an opening quote.
_LITERAL_LOOKBACK = 4096


@check(
    id="STR-001",
    title="Network indicators (URL, domain, IP address, e-mail)",
    description=(
        "Network indicators found in the artifact's text view after normalisation and "
        "allow-listing; context for the analyst and the IOC export (CL 3.5, 7.1)."
    ),
    recommendation="Check the indicators against threat intelligence in a separate, approved step.",
    applies_to=("*",),
    default_severity=Severity.INFO,
    score_category=ScoreCategory.META,
    models=(TEXT,),
    checklist_ref="3.5, 7.1",
)
def str_network_iocs(ctx: CheckContext) -> CheckOutcome:
    """Extract URL, domain, IPv4/IPv6 and e-mail IOCs outside the allowlist."""
    idx = text_index(ctx.model(TEXT))
    filt = _Filters(ctx, idx.text)
    evidence: list[Evidence] = []
    for h in search_all(idx, (sp.URL,), ctx):
        url = refang(h.value).rstrip(".,;:)]")
        host = url_host(url)
        if not host or is_allowlisted(host, filt.allow):
            continue
        filt.url_spans.append((h.pos, h.end))
        evidence.append(hit_evidence(idx, Hit("ioc.url", url, h.pos, h.end), ctx, value=url))
    kinds = (
        ("ioc.domain", sp.DOMAIN, filt.domain),
        ("ioc.ipv4", sp.IPV4, filt.ipv4),
        ("ioc.ipv6", sp.IPV6, filt.ipv6),
        ("ioc.email", sp.EMAIL, filt.email),
    )
    for pattern_id, pat, normalise in kinds:
        for h in search_all(idx, (pat,), ctx):
            value = normalise(h.value, h.pos)
            if value is not None:
                hit = Hit(pattern_id, value, h.pos, h.end)
                evidence.append(hit_evidence(idx, hit, ctx, value=value))
    return finish(evidence, metrics={"patterns_evaluated": 5})


class _Filters:
    """Per-kind normalisation and filtering; ``None`` drops a match."""

    def __init__(self, ctx: CheckContext, text: str) -> None:
        self.ctx = ctx
        self.text = text
        self.allow = ctx.settings.ioc_allowlist
        self.url_spans: list[tuple[int, int]] = []

    def inside_url(self, pos: int) -> bool:
        return any(s <= pos < e for s, e in self.url_spans)

    def _host_ok(self, host: str) -> bool:
        return valid_tld(host.rsplit(".", 1)[-1]) and not is_allowlisted(host, self.allow)

    def domain(self, raw: str, pos: int) -> str | None:
        dom = refang(raw).lower()
        if self.inside_url(pos) or not self._host_ok(dom):
            return None
        if self.ctx.real_type in CODE_TYPES and not in_string_literal(self.text, pos):
            return None  # ``sh.run`` / ``obj.app`` member access, not a host (ANL-19)
        if _MEMBER_USE.match(self.text, pos + len(raw)):
            return None  # ``a.download = name`` / ``x.app(...)`` in inline script, not a host
        # Binary data: printable islands such as ``3.nb`` in glyph bytes are not hosts.
        if self.ctx.real_type not in TEXTUAL_TYPES and not binary_domain_ok(dom):
            return None
        return dom

    def ipv4(self, raw: str, pos: int) -> str | None:
        ip = refang(raw)
        return ip if not self.inside_url(pos) and is_external_ip(ip) else None

    def ipv6(self, raw: str, pos: int) -> str | None:
        return None if self.inside_url(pos) else ipv6_indicator(raw)

    def email(self, raw: str, pos: int) -> str | None:
        mail = raw.lower()
        ok = not self.inside_url(pos) and self._host_ok(mail.rsplit("@", 1)[-1])
        return mail if ok else None
