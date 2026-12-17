"""STR-001: Network IOCs - URL / domain / IP (catalog 8.2).

What: URLs (``http(s)/ftp/ws(s)://``, defanged ``hxxp`` and ``[.]`` accepted),
bare domains whose TLD validates (file-extension look-alikes such as ``.exe``,
``.dll``, ``.js`` are not TLDs) and IPv4 addresses (version-like strings such
as ``6.1.7601.1`` excluded) are extracted from the text view. IOCs are
re-fanged and lower-cased; allow-listed hosts (XML namespaces, PKI/OCSP/CRL,
``ScanSettings.ioc_allowlist``), RFC1918/loopback/link-local IPs and domains
already contained in a URL are dropped. In parsed code (scripts, VBA,
inline/PDF JavaScript) a bare domain must sit in a quoted literal, so member
access such as ``sh.run`` is not a domain (ANL-19). Evidence ``pattern_id`` is
``ioc.url`` / ``ioc.domain`` / ``ioc.ipv4`` so Aggregate builds the IOC
list (role ``unknown``, CL 7.3); renderers defang.

Why: context and IOC list; not a risk on its own (PRD FR-26).

Severity: info.

FP: not applicable (info).
"""

from __future__ import annotations

from urllib.parse import urlsplit

from malscope.checks.gen._base import finish
from malscope.checks.gen._text import Hit, hit_evidence, search_all, text_index
from malscope.checks.scr._common import CODE_TYPES
from malscope.checks.str import _patterns as sp
from malscope.checks.str._common import is_allowlisted, is_external_ip, refang, valid_tld
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import ScoreCategory, Severity
from malscope.core.modelkeys import TEXT
from malscope.core.models import Evidence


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
    title="Network indicators (URL, domain, IP address)",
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
    """Extract URL, domain and IPv4 IOCs outside the allowlist."""
    idx = text_index(ctx.model(TEXT))
    allow = ctx.settings.ioc_allowlist
    evidence: list[Evidence] = []
    url_spans: list[tuple[int, int]] = []
    for h in search_all(idx, (sp.URL,), ctx):
        url = refang(h.value).rstrip(".,;:)]")
        host = url_host(url)
        if not host or is_allowlisted(host, allow):
            continue
        url_spans.append((h.pos, h.end))
        evidence.append(hit_evidence(idx, Hit("ioc.url", url, h.pos, h.end), ctx, value=url))

    def inside(pos: int) -> bool:
        return any(s <= pos < e for s, e in url_spans)

    code = ctx.real_type in CODE_TYPES
    for h in search_all(idx, (sp.DOMAIN,), ctx):
        dom = refang(h.value).lower()
        if inside(h.pos) or not valid_tld(dom.rsplit(".", 1)[-1]) or is_allowlisted(dom, allow):
            continue
        if code and not in_string_literal(idx.text, h.pos):
            continue  # ``sh.run`` / ``obj.app`` member access, not a host (ANL-19)
        evidence.append(hit_evidence(idx, Hit("ioc.domain", dom, h.pos, h.end), ctx, value=dom))
    for h in search_all(idx, (sp.IPV4,), ctx):
        ip = refang(h.value)
        if inside(h.pos) or not is_external_ip(ip):
            continue
        evidence.append(hit_evidence(idx, Hit("ioc.ipv4", ip, h.pos, h.end), ctx, value=ip))
    return finish(evidence, metrics={"patterns_evaluated": 3})
