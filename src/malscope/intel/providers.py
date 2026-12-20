"""Threat-intelligence providers: request building and answer parsing.

Only *passive lookups* are made: nothing is uploaded, no URL is submitted for
scanning and no sample leaves the host. This module builds requests and
parses answers; the network call itself is made by
:mod:`malscope.scoring.providers.intel_http` (SEC-65).

Provider answers are untrusted input: parsing never raises, every field is
type-checked, labels are shortened to printable text and links are built
from validated values only (never copied from a response).
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import urllib.parse
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any, Final

from malscope.core.enums import IntelVerdict
from malscope.core.models import IntelResult

__all__ = [
    "PROVIDERS",
    "Provider",
    "Request",
    "Thresholds",
    "clean_label",
]

_V = IntelVerdict
_LABEL_MAX: Final = 100
_PRINTABLE: Final = re.compile(r"[^\x20-\x7e]")
_HEX64: Final = re.compile(r"^[0-9a-f]{64}$")


@dataclass(frozen=True, slots=True)
class Request:
    """One HTTP request (``headers`` may carry the API key; never log it)."""

    method: str
    url: str
    headers: Mapping[str, str]
    body: bytes | None = None


@dataclass(frozen=True, slots=True)
class Thresholds:
    """Verdict thresholds (``[intel]`` config)."""

    vt_malicious_min: int = 3
    abuseipdb_malicious_min: int = 75
    abuseipdb_suspicious_min: int = 25


Builder = Callable[[str, str, str], Request]
Parser = Callable[[str, str, int, bytes, Thresholds], IntelResult]


@dataclass(frozen=True, slots=True)
class Provider:
    """A threat-intelligence source."""

    name: str
    title: str
    env: str
    kinds: frozenset[str]
    build: Builder
    parse: Parser


def clean_label(value: object) -> str | None:
    """Printable ASCII, at most 100 characters, or ``None``."""
    if not isinstance(value, str):
        return None
    text = _PRINTABLE.sub("", value).strip()
    if not text:
        return None
    return text if len(text) <= _LABEL_MAX else text[: _LABEL_MAX - 3] + "..."


def _json(body: bytes) -> Any:
    try:
        return json.loads(body.decode("utf-8", "replace"))
    except ValueError:
        return None


def _int(value: object) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _http_error(source: str, status: int) -> IntelResult | None:
    """Common HTTP failures; ``None`` when the status needs provider parsing."""
    if status in (401, 403):
        return IntelResult(source, _V.ERROR, note="API key rejected")
    if status == 429:
        return IntelResult(source, _V.ERROR, note="rate limit or quota exceeded")
    if status >= 300 and status != 404:
        return IntelResult(source, _V.ERROR, note=f"HTTP {status}")
    return None


def _q(value: str) -> str:
    return urllib.parse.quote(value, safe="")


# --------------------------------------------------------------------------- #
# VirusTotal (API v3, GET only - never POST /urls, which would submit a scan)
# --------------------------------------------------------------------------- #
VT_BASE: Final = "https://www.virustotal.com/api/v3"
_VT_PATH: Final = {
    "hash": "files",
    "url": "urls",
    "domain": "domains",
    "ipv4": "ip_addresses",
    "ipv6": "ip_addresses",
}
_VT_GUI: Final = {
    "hash": "file",
    "url": "url",
    "domain": "domain",
    "ipv4": "ip-address",
    "ipv6": "ip-address",
}


def vt_url_id(url: str) -> str:
    """VirusTotal URL identifier: unpadded URL-safe base64 of the URL."""
    return base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").rstrip("=")


def _vt_build(kind: str, value: str, key: str) -> Request:
    ident = vt_url_id(value) if kind == "url" else _q(value)
    return Request(
        "GET",
        f"{VT_BASE}/{_VT_PATH[kind]}/{ident}",
        {"x-apikey": key, "Accept": "application/json"},
    )


def _vt_link(kind: str, value: str) -> str:
    ident = hashlib.sha256(value.encode("utf-8")).hexdigest() if kind == "url" else _q(value)
    return f"https://www.virustotal.com/gui/{_VT_GUI[kind]}/{ident}"


def _vt_parse(kind: str, value: str, status: int, body: bytes, th: Thresholds) -> IntelResult:
    src = "virustotal"
    if status == 404:
        return IntelResult(src, _V.NOT_FOUND)
    err = _http_error(src, status)
    if err is not None:
        return err
    doc = _json(body)
    data = doc.get("data") if isinstance(doc, dict) else None
    attrs = data.get("attributes") if isinstance(data, dict) else None
    stats = attrs.get("last_analysis_stats") if isinstance(attrs, dict) else None
    if not isinstance(attrs, dict) or not isinstance(stats, dict):
        return IntelResult(src, _V.ERROR, note="unexpected response")
    counts = {k: v for k, v in stats.items() if _int(v) is not None}
    total = sum(counts.values())
    malicious = counts.get("malicious", 0)
    suspicious = counts.get("suspicious", 0)
    label = None
    if kind == "hash":
        ptc = attrs.get("popular_threat_classification")
        if isinstance(ptc, dict):
            label = clean_label(ptc.get("suggested_threat_label"))
    if total == 0:
        verdict = _V.NOT_FOUND
    elif malicious >= th.vt_malicious_min:
        verdict = _V.MALICIOUS
    elif malicious or suspicious:
        verdict = _V.SUSPICIOUS
    else:
        verdict = _V.CLEAN
    return IntelResult(src, verdict, malicious, total, label, _vt_link(kind, value))


# --------------------------------------------------------------------------- #
# abuse.ch: MalwareBazaar, URLhaus, ThreatFox (one Auth-Key for all three)
# --------------------------------------------------------------------------- #
MB_URL: Final = "https://mb-api.abuse.ch/api/v1/"
URLHAUS_BASE: Final = "https://urlhaus-api.abuse.ch/v1"
THREATFOX_URL: Final = "https://threatfox-api.abuse.ch/api/v1/"
_FORM: Final = "application/x-www-form-urlencoded"


def _abusech_status(src: str, doc: Any) -> tuple[str, IntelResult | None]:
    if not isinstance(doc, dict) or not isinstance(doc.get("query_status"), str):
        return "", IntelResult(src, _V.ERROR, note="unexpected response")
    qs = str(doc["query_status"])
    if qs in ("hash_not_found", "file_not_found", "no_results", "no_result"):
        return qs, IntelResult(src, _V.NOT_FOUND)
    if qs in ("unknown_auth_key", "user_blacklisted"):
        return qs, IntelResult(src, _V.ERROR, note="API key rejected")
    if qs != "ok":
        return qs, IntelResult(src, _V.ERROR, note=clean_label(qs))
    return qs, None


def _tags(value: object, limit: int = 3) -> str | None:
    if not isinstance(value, list):
        return None
    items = [t for t in (clean_label(v) for v in value[:limit]) if t]
    return ", ".join(items) or None


def _mb_build(kind: str, value: str, key: str) -> Request:
    del kind
    body = urllib.parse.urlencode({"query": "get_info", "hash": value}).encode()
    return Request("POST", MB_URL, {"Auth-Key": key, "Content-Type": _FORM}, body)


def _mb_parse(kind: str, value: str, status: int, body: bytes, th: Thresholds) -> IntelResult:
    del kind, value, th
    src = "malwarebazaar"
    err = _http_error(src, status)
    if err is not None:
        return err
    _, res = _abusech_status(src, doc := _json(body))
    if res is not None:
        return res
    data = doc.get("data")
    item = data[0] if isinstance(data, list) and data and isinstance(data[0], dict) else {}
    label = clean_label(item.get("signature")) or _tags(item.get("tags"))
    sha = item.get("sha256_hash")
    link = (
        f"https://bazaar.abuse.ch/sample/{sha}/"
        if isinstance(sha, str) and _HEX64.match(sha)
        else None
    )
    return IntelResult(src, _V.MALICIOUS, label=label, link=link)


def _urlhaus_build(kind: str, value: str, key: str) -> Request:
    field = "url" if kind == "url" else "host"
    body = urllib.parse.urlencode({field: value}).encode()
    return Request(
        "POST", f"{URLHAUS_BASE}/{field}/", {"Auth-Key": key, "Content-Type": _FORM}, body
    )


def _urlhaus_parse(kind: str, value: str, status: int, body: bytes, th: Thresholds) -> IntelResult:
    del th
    src = "urlhaus"
    err = _http_error(src, status)
    if err is not None:
        return err
    _, res = _abusech_status(src, doc := _json(body))
    if res is not None:
        return res
    if kind == "url":
        threat = clean_label(doc.get("threat"))
        url_status = clean_label(doc.get("url_status"))
        label = ", ".join(x for x in (threat, url_status, _tags(doc.get("tags"))) if x) or None
        ident = _int(doc.get("id")) or (
            int(doc["id"]) if str(doc.get("id", "")).isdigit() else None
        )
        link = f"https://urlhaus.abuse.ch/url/{ident}/" if ident is not None else None
        return IntelResult(src, _V.MALICIOUS, label=label, link=link)
    count = _int(doc.get("url_count"))
    if count is None and str(doc.get("url_count", "")).isdigit():
        count = int(doc["url_count"])
    label = f"{count} malware URL(s) on this host" if count is not None else None
    return IntelResult(
        src,
        _V.MALICIOUS,
        detections=count,
        label=label,
        link=f"https://urlhaus.abuse.ch/host/{_q(value)}/",
    )


def _tf_build(kind: str, value: str, key: str) -> Request:
    # ThreatFox stores IPs as ``ip:port``: wildcard search, filtered in the parser.
    exact = kind not in ("ipv4", "ipv6")
    body = json.dumps({"query": "search_ioc", "search_term": value, "exact_match": exact})
    return Request(
        "POST",
        THREATFOX_URL,
        {"Auth-Key": key, "Content-Type": "application/json"},
        body.encode(),
    )


def _tf_match(kind: str, value: str, ioc: object) -> bool:
    if not isinstance(ioc, str):
        return False
    ioc = ioc.lower()
    target = value.lower()
    if kind in ("ipv4", "ipv6"):
        return ioc == target or ioc.startswith(target + ":") or ioc.startswith(f"[{target}]:")
    return ioc == target


def _tf_parse(kind: str, value: str, status: int, body: bytes, th: Thresholds) -> IntelResult:
    del th
    src = "threatfox"
    err = _http_error(src, status)
    if err is not None:
        return err
    _, res = _abusech_status(src, doc := _json(body))
    if res is not None:
        return res
    data = doc.get("data")
    items = [
        d
        for d in (data if isinstance(data, list) else [])
        if isinstance(d, dict) and _tf_match(kind, value, d.get("ioc"))
    ]
    if not items:
        return IntelResult(src, _V.NOT_FOUND)
    first = items[0]
    label = (
        ", ".join(
            x
            for x in (
                clean_label(first.get("malware_printable")),
                clean_label(first.get("threat_type")),
            )
            if x
        )
        or None
    )
    ident = first.get("id")
    ident_s = str(ident) if isinstance(ident, (int, str)) and str(ident).isdigit() else None
    link = f"https://threatfox.abuse.ch/ioc/{ident_s}/" if ident_s else None
    return IntelResult(src, _V.MALICIOUS, detections=len(items), label=label, link=link)


# --------------------------------------------------------------------------- #
# AbuseIPDB (API v2 check)
# --------------------------------------------------------------------------- #
ABUSEIPDB_URL: Final = "https://api.abuseipdb.com/api/v2/check"


def _aip_build(kind: str, value: str, key: str) -> Request:
    del kind
    query = urllib.parse.urlencode({"ipAddress": value, "maxAgeInDays": 90})
    return Request("GET", f"{ABUSEIPDB_URL}?{query}", {"Key": key, "Accept": "application/json"})


def _aip_parse(kind: str, value: str, status: int, body: bytes, th: Thresholds) -> IntelResult:
    del kind
    src = "abuseipdb"
    err = _http_error(src, status)
    if err is not None:
        return err
    doc = _json(body)
    data = doc.get("data") if isinstance(doc, dict) else None
    score = _int(data.get("abuseConfidenceScore")) if isinstance(data, dict) else None
    if score is None or not isinstance(data, dict):
        return IntelResult(src, _V.ERROR, note="unexpected response")
    reports = _int(data.get("totalReports")) or 0
    if score >= th.abuseipdb_malicious_min:
        verdict = _V.MALICIOUS
    elif score >= th.abuseipdb_suspicious_min:
        verdict = _V.SUSPICIOUS
    elif reports == 0:
        verdict = _V.NOT_FOUND
    else:
        verdict = _V.CLEAN
    return IntelResult(
        src,
        verdict,
        score,
        100,
        f"confidence {score}%, {reports} report(s)",
        f"https://www.abuseipdb.com/check/{_q(value)}",
    )


#: Providers in lookup order. ``env`` names the API-key variable.
PROVIDERS: Final[tuple[Provider, ...]] = (
    Provider(
        "virustotal",
        "VirusTotal",
        "MALSCOPE_VT_API_KEY",
        frozenset({"hash", "url", "domain", "ipv4", "ipv6"}),
        _vt_build,
        _vt_parse,
    ),
    Provider(
        "malwarebazaar",
        "MalwareBazaar",
        "MALSCOPE_ABUSECH_API_KEY",
        frozenset({"hash"}),
        _mb_build,
        _mb_parse,
    ),
    Provider(
        "urlhaus",
        "URLhaus",
        "MALSCOPE_ABUSECH_API_KEY",
        frozenset({"url", "domain", "ipv4"}),
        _urlhaus_build,
        _urlhaus_parse,
    ),
    Provider(
        "threatfox",
        "ThreatFox",
        "MALSCOPE_ABUSECH_API_KEY",
        frozenset({"url", "domain", "ipv4", "ipv6"}),
        _tf_build,
        _tf_parse,
    ),
    Provider(
        "abuseipdb",
        "AbuseIPDB",
        "MALSCOPE_ABUSEIPDB_API_KEY",
        frozenset({"ipv4", "ipv6"}),
        _aip_build,
        _aip_parse,
    ),
)
