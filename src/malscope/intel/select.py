"""Which indicators are worth a threat-intelligence lookup ("important IOCs").

Policy (deterministic; ``[intel]`` config):

* **File hashes** - the submitted file's SHA-256 always; embedded artifacts
  (children) when they are executable or script content, or carry a finding of
  at least ``min_severity``. Ranked by their strongest finding, at most
  ``max_hashes`` in total (root included). Hashes merely *mentioned* in the
  content (``ioc.hash``) only with ``query_embedded_hashes``.
* **Network indicators** (URL, domain, IPv4, IPv6) - only when *linked* to a
  finding of at least ``min_severity``: the indicator (or its host) appears in
  that finding's evidence, or it was found in an artifact whose strongest
  finding is ``high`` or ``critical`` (not for widely used benign hosts such as
  ``microsoft.com`` or ``github.com``, :data:`POPULAR_DOMAINS`). Ranked by that
  severity, direct links first, URLs before domains before IPs, at most
  ``max_network``. A domain whose URL is already selected is covered by the
  URL lookup.
* **Never looked up** - e-mail, path, registry and mutex indicators; reserved
  and documentation names and addresses (``.invalid``, ``.test``,
  ``.example``, ``.local``, ``example.com``, ``192.0.2.0/24``, ``2001:db8::/32``
  ...), ``.onion``, the IOC allowlist and ``[redaction] internal_domains``.
"""

from __future__ import annotations

import ipaddress
from collections import defaultdict
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from typing import Final
from urllib.parse import urlsplit

from malscope.core.enums import ScoreCategory, Severity
from malscope.core.filetypes import GROUPS, FileType
from malscope.core.models import IOC, Artifact, Finding

__all__ = [
    "NETWORK_KINDS",
    "POPULAR_DOMAINS",
    "Candidate",
    "is_popular",
    "lookup_allowed",
    "select_candidates",
]

NETWORK_KINDS: Final = ("url", "domain", "ipv4", "ipv6")
_KIND_ORDER: Final = {"url": 0, "domain": 1, "ipv4": 2, "ipv6": 3}
#: Content whose hash is worth a lookup even without a finding.
_HASHABLE_TYPES: Final = (
    GROUPS["pe_group"]
    | GROUPS["script_real"]
    | {FileType.ELF, FileType.MACHO, FileType.MSI, FileType.APK, FileType.JAR, FileType.LNK}
    | {FileType.OLE_OFFICE, FileType.OOXML, FileType.RTF, FileType.PDF, FileType.ONENOTE}
)
_RESERVED_TLDS: Final = frozenset(
    {"invalid", "test", "example", "localhost", "local", "internal", "lan", "corp", "home", "onion"}
)
_RESERVED_DOMAINS: Final = frozenset({"example.com", "example.net", "example.org", "home.arpa"})
#: Widely used benign infrastructure: looked up only when a finding's evidence
#: names it directly (``raw.githubusercontent.com`` in a download cradle), never
#: merely because it sits in a malicious artifact.
POPULAR_DOMAINS: Final = frozenset(
    {
        "microsoft.com",
        "windows.com",
        "windowsupdate.com",
        "office.com",
        "office.net",
        "live.com",
        "msn.com",
        "bing.com",
        "azure.com",
        "google.com",
        "gstatic.com",
        "googleapis.com",
        "youtube.com",
        "apple.com",
        "icloud.com",
        "adobe.com",
        "mozilla.org",
        "w3.org",
        "xmlsoap.org",
        "openxmlformats.org",
        "digicert.com",
        "verisign.com",
        "sectigo.com",
        "globalsign.com",
        "letsencrypt.org",
        "amazon.com",
        "cloudflare.com",
        "wikipedia.org",
        "python.org",
        "github.com",
        "githubusercontent.com",
        "oracle.com",
    }
)
_DOC_NETS: Final = tuple(
    ipaddress.ip_network(n)
    for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")
)


@dataclass(frozen=True, slots=True)
class Candidate:
    """An indicator selected for lookup."""

    kind: str
    value: str
    reason: str
    artifact_id: str | None = None


def host_of(kind: str, value: str) -> str:
    """Lower-cased host of a URL/domain/IP indicator ("" when unknown)."""
    if kind == "url":
        try:
            return (urlsplit(value).hostname or "").lower()
        except ValueError:
            return ""
    return value.lower()


def _domain_reserved(host: str, blocked: Iterable[str]) -> bool:
    host = host.strip(".")
    tld = host.rsplit(".", 1)[-1]
    if tld in _RESERVED_TLDS or not host:
        return True
    for item in (*_RESERVED_DOMAINS, *blocked):
        item = item.strip(".").lower()
        if item and (host == item or host.endswith("." + item)):
            return True
    return False


def is_popular(host: str) -> bool:
    """True for :data:`POPULAR_DOMAINS` and their subdomains."""
    host = host.lower().strip(".")
    return any(host == d or host.endswith("." + d) for d in POPULAR_DOMAINS)


def lookup_allowed(kind: str, value: str, blocked: Iterable[str] = ()) -> bool:
    """False for reserved/documentation/internal indicators (never sent out)."""
    host = host_of(kind, value)
    try:
        ip = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        ip = None
    if ip is not None:
        return ip.is_global and not any(ip in net for net in _DOC_NETS)
    if kind in ("ipv4", "ipv6"):
        return False
    return not _domain_reserved(host, blocked)


def _direct_link(ioc: IOC, findings: Sequence[Finding]) -> Finding | None:
    """Strongest non-meta finding whose evidence names the indicator (or its host)."""
    needles = {ioc.value.lower(), host_of(ioc.kind, ioc.value)} - {""}
    best: Finding | None = None
    for f in findings:
        if not f.counts or f.score_category is ScoreCategory.META or f.severity is Severity.INFO:
            continue
        values = [str(e.value).lower() for e in f.evidence]
        named = any(n in v for v in values for n in needles)
        if named and (best is None or f.severity.rank > best.severity.rank):
            best = f
    return best


def _linked_severity(
    ioc: IOC,
    by_artifact: dict[str, list[Finding]],
    all_findings: Sequence[Finding],
) -> tuple[Severity | None, str, bool]:
    """Strongest severity that makes ``ioc`` important, a short reason and ``direct``.

    ``direct`` is True when a finding's evidence names the indicator; otherwise
    the indicator only shares an artifact with a high/critical finding.
    """
    linked = _direct_link(ioc, all_findings)
    if linked is not None:
        return linked.severity, f"{linked.check_id}, {linked.severity.value}", True
    strongest = max(
        (f for f in by_artifact.get(ioc.artifact_id, ()) if f.counts),
        key=lambda f: f.severity.rank,
        default=None,
    )
    if strongest is None or strongest.severity.rank < Severity.HIGH.rank:
        return None, "", False
    if is_popular(host_of(ioc.kind, ioc.value)):
        return None, "", False
    return strongest.severity, f"in an artifact with a {strongest.severity.value} finding", False


def _select_hashes(
    artifacts: Sequence[Artifact],
    by_artifact: dict[str, list[Finding]],
    iocs: Sequence[IOC],
    min_severity: Severity,
    max_hashes: int,
    query_embedded_hashes: bool,
) -> list[Candidate]:
    def strongest(aid: str) -> Severity | None:
        sev = [f.severity for f in by_artifact.get(aid, ()) if f.counts]
        return Severity.max_of(*sev) if sev else None

    hashes: list[Candidate] = []
    root = next((a for a in artifacts if a.parent_id is None), None)
    if root is not None and max_hashes > 0:
        hashes.append(Candidate("hash", root.hashes.sha256, "submitted file", root.id))
    ranked: list[tuple[int, int, str, Candidate]] = []
    for a in artifacts:
        sev = strongest(a.id)
        hashable = a.type_info.real_type in _HASHABLE_TYPES
        if a.parent_id is None or (not hashable and (sev is None or sev.rank < min_severity.rank)):
            continue
        what = f"embedded {a.type_info.real_type.value}"
        reason = f"{what} with a {sev.value} finding" if sev and sev is not Severity.INFO else what
        rank = sev.rank if sev else -1
        ranked.append((-rank, a.depth, a.id, Candidate("hash", a.hashes.sha256, reason, a.id)))
    extra = [c for *_, c in sorted(ranked, key=lambda t: t[:3])]
    if query_embedded_hashes:
        extra += [
            Candidate("hash", i.value, "hash mentioned in the content", i.artifact_id)
            for i in iocs
            if i.kind == "hash"
        ]
    seen = {c.value for c in hashes}
    for cand in extra:
        if len(hashes) >= max_hashes:
            break
        if cand.value not in seen:
            seen.add(cand.value)
            hashes.append(cand)
    return hashes


def _select_network(
    iocs: Sequence[IOC],
    by_artifact: dict[str, list[Finding]],
    findings: Sequence[Finding],
    min_severity: Severity,
    max_network: int,
    blocked: tuple[str, ...],
) -> list[Candidate]:
    ranked: list[tuple[int, int, int, str, Candidate]] = []
    for ioc in iocs:
        if ioc.kind not in NETWORK_KINDS or not lookup_allowed(ioc.kind, ioc.value, blocked):
            continue
        sev, why, direct = _linked_severity(ioc, by_artifact, findings)
        if sev is None or sev.rank < min_severity.rank:
            continue
        cand = Candidate(ioc.kind, ioc.value, why, ioc.artifact_id)
        ranked.append((-sev.rank, 0 if direct else 1, _KIND_ORDER[ioc.kind], ioc.value, cand))
    picked: list[Candidate] = []
    hosts: set[str] = set()
    seen: set[tuple[str, str]] = set()
    for *_, cand in sorted(ranked, key=lambda t: t[:4]):
        if len(picked) >= max_network:
            break
        key = (cand.kind, cand.value)
        if key in seen or (cand.kind == "domain" and cand.value.lower() in hosts):
            continue
        seen.add(key)
        picked.append(cand)
        if cand.kind == "url":
            hosts.add(host_of("url", cand.value))
    return picked


def select_candidates(
    *,
    artifacts: Sequence[Artifact],
    findings: Sequence[Finding],
    iocs: Sequence[IOC],
    min_severity: Severity,
    max_hashes: int,
    max_network: int,
    query_embedded_hashes: bool = False,
    blocked_domains: Iterable[str] = (),
) -> tuple[list[Candidate], int]:
    """Return ``(candidates, not_selected)``; see the module docstring for the policy.

    ``not_selected`` counts the report's IOCs that are not looked up.
    """
    by_artifact: dict[str, list[Finding]] = defaultdict(list)
    for f in findings:
        by_artifact[f.artifact_id].append(f)
    hashes = _select_hashes(
        artifacts, by_artifact, iocs, min_severity, max_hashes, query_embedded_hashes
    )
    network = _select_network(
        iocs, by_artifact, findings, min_severity, max_network, tuple(blocked_domains)
    )
    looked_up = {(c.kind, c.value) for c in (*hashes, *network)}
    not_selected = sum(1 for i in iocs if (i.kind, i.value) not in looked_up)
    return [*hashes, *network], not_selected
