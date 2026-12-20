"""STR family helpers: IOC normalisation/allowlist, secret masking, shared evaluators.

IOC rules (catalog 8.2 intro, CL 7.2): IOCs are lower-cased, re-fanged
(``hxxp``, ``[.]``), allow-listed domains (XML namespaces, PKI) and the
configured organisation allowlist are dropped; RFC1918/loopback/link-local and
version-like strings are not IPs.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable, Sequence
from typing import Final

from malscope.checks.gen._regex import Pat
from malscope.checks.gen._text import Hit, TextIndex, hit_evidence, search_all, text_index
from malscope.checks.str import _patterns as sp
from malscope.core.context import CheckContext
from malscope.core.modelkeys import TEXT
from malscope.core.models import Evidence

__all__ = [
    "ALLOWLIST_DOMAINS",
    "hash_indicator",
    "ipv6_indicator",
    "is_allowlisted",
    "is_external_ip",
    "mask_secret",
    "pattern_evidence",
    "ransom_note_hits",
    "refang",
    "secret_value",
    "valid_tld",
]

ALLOWLIST_DOMAINS: Final = frozenset(
    {
        "schemas.openxmlformats.org",
        "schemas.microsoft.com",
        "www.w3.org",
        "w3.org",
        "ns.adobe.com",
        "purl.org",
        "ocsp.digicert.com",
        "crl.microsoft.com",
        "www.microsoft.com",
        "ocsp.sectigo.com",
        "crl.sectigo.com",
        "ocsp.globalsign.com",
        "crl.globalsign.net",
        "ocsp.verisign.com",
        "crl.verisign.com",
        "ts-ocsp.ws.symantec.com",
        "ocsp.usertrust.com",
        "crl.usertrust.com",
        "cacerts.digicert.com",
        "crl3.digicert.com",
        "crl4.digicert.com",
    }
)
_ALLOW_SUFFIXES: Final = (
    "schemas.openxmlformats.org",
    "schemas.microsoft.com",
    "w3.org",
    "purl.org",
)

#: Common generic TLDs. Two-letter labels must be a delegated ccTLD
#: (:data:`_CCTLDS`) and not a file-extension look-alike (:data:`_EXT_LIKE`).
_GTLDS: Final = frozenset(
    [
        "com",
        "net",
        "org",
        "info",
        "biz",
        "edu",
        "gov",
        "mil",
        "int",
        "arpa",
        "io",
        "co",
        "me",
        "xyz",
        "top",
        "online",
        "site",
        "club",
        "app",
        "dev",
        "cloud",
        "shop",
        "store",
        "tech",
        "live",
        "pro",
        "mobi",
        "name",
        "asia",
        "tel",
        "travel",
        "jobs",
        "icu",
        "buzz",
        "monster",
        "cyou",
        "rest",
        "sbs",
        "cfd",
        "click",
        "link",
        "quest",
        "lol",
        "fun",
        "space",
        "website",
        "work",
        "today",
        "life",
        "world",
        "digital",
        "network",
        "email",
        "support",
        "services",
        "solutions",
        "center",
        "company",
        "group",
        "ltd",
        "cam",
        "bar",
        "ink",
        "wang",
        "win",
        "bid",
        "loan",
        "date",
        "review",
        "stream",
        "download",
        "racing",
        "party",
        "trade",
        "science",
        "men",
        "kim",
        "host",
        "press",
        "news",
        "blog",
        "page",
        "zone",
        "agency",
        "global",
        "media",
        "one",
        "best",
        "run",
        "run",
        "vip",
        "art",
        "fit",
        "pw",
        "cc",
        "tk",
        "ml",
        "ga",
        "cf",
        "gq",
    ]
)
#: Delegated country-code TLDs (IANA root zone; ISO 3166-1 alpha-2 plus ac/eu/su/uk).
_CCTLDS: Final = frozenset(
    (
        "ac",
        "ad",
        "ae",
        "af",
        "ag",
        "ai",
        "al",
        "am",
        "ao",
        "aq",
        "ar",
        "as",
        "at",
        "au",
        "aw",
        "ax",
        "az",
        "ba",
        "bb",
        "bd",
        "be",
        "bf",
        "bg",
        "bh",
        "bi",
        "bj",
        "bm",
        "bn",
        "bo",
        "br",
        "bs",
        "bt",
        "bv",
        "bw",
        "by",
        "bz",
        "ca",
        "cc",
        "cd",
        "cf",
        "cg",
        "ch",
        "ci",
        "ck",
        "cl",
        "cm",
        "cn",
        "co",
        "cr",
        "cu",
        "cv",
        "cw",
        "cx",
        "cy",
        "cz",
        "de",
        "dj",
        "dk",
        "dm",
        "do",
        "dz",
        "ec",
        "ee",
        "eg",
        "er",
        "es",
        "et",
        "eu",
        "fi",
        "fj",
        "fk",
        "fm",
        "fo",
        "fr",
        "ga",
        "gb",
        "gd",
        "ge",
        "gf",
        "gg",
        "gh",
        "gi",
        "gl",
        "gm",
        "gn",
        "gp",
        "gq",
        "gr",
        "gs",
        "gt",
        "gu",
        "gw",
        "gy",
        "hk",
        "hm",
        "hn",
        "hr",
        "ht",
        "hu",
        "id",
        "ie",
        "il",
        "im",
        "in",
        "io",
        "iq",
        "ir",
        "is",
        "it",
        "je",
        "jm",
        "jo",
        "jp",
        "ke",
        "kg",
        "kh",
        "ki",
        "km",
        "kn",
        "kp",
        "kr",
        "kw",
        "ky",
        "kz",
        "la",
        "lb",
        "lc",
        "li",
        "lk",
        "lr",
        "ls",
        "lt",
        "lu",
        "lv",
        "ly",
        "ma",
        "mc",
        "md",
        "me",
        "mg",
        "mh",
        "mk",
        "ml",
        "mm",
        "mn",
        "mo",
        "mp",
        "mq",
        "mr",
        "ms",
        "mt",
        "mu",
        "mv",
        "mw",
        "mx",
        "my",
        "mz",
        "na",
        "nc",
        "ne",
        "nf",
        "ng",
        "ni",
        "nl",
        "no",
        "np",
        "nr",
        "nu",
        "nz",
        "om",
        "pa",
        "pe",
        "pf",
        "pg",
        "ph",
        "pk",
        "pl",
        "pm",
        "pn",
        "pr",
        "ps",
        "pt",
        "pw",
        "py",
        "qa",
        "re",
        "ro",
        "rs",
        "ru",
        "rw",
        "sa",
        "sb",
        "sc",
        "sd",
        "se",
        "sg",
        "sh",
        "si",
        "sj",
        "sk",
        "sl",
        "sm",
        "sn",
        "so",
        "sr",
        "ss",
        "st",
        "su",
        "sv",
        "sx",
        "sy",
        "sz",
        "tc",
        "td",
        "tf",
        "tg",
        "th",
        "tj",
        "tk",
        "tl",
        "tm",
        "tn",
        "to",
        "tr",
        "tt",
        "tv",
        "tw",
        "tz",
        "ua",
        "ug",
        "uk",
        "us",
        "uy",
        "uz",
        "va",
        "vc",
        "ve",
        "vg",
        "vi",
        "vn",
        "vu",
        "wf",
        "ws",
        "ye",
        "yt",
        "za",
        "zm",
        "zw",
    )
)
_EXT_LIKE: Final = frozenset(
    [
        "js",
        "py",
        "sh",
        "pl",
        "cs",
        "rb",
        "md",
        "so",
        "ps",
        "vb",
        "db",
        "ui",
        "hh",
        "dl",
        "rs",
        "go",
        "ts",
        "ko",
        "mo",
        "am",
        "pm",
        "lo",
        "ws",
    ]
)


def valid_tld(tld: str) -> bool:
    """Return True if ``tld`` looks like a real top-level domain."""
    t = tld.lower()
    if len(t) == 2:
        return t in _CCTLDS and t not in _EXT_LIKE
    return t in _GTLDS


def refang(value: str) -> str:
    """Undo common defanging: ``hxxp``, ``[.]``, ``(.)``, ``[://]``, ``[:]//``."""
    out = (
        value.replace("[.]", ".")
        .replace("(.)", ".")
        .replace("[://]", "://")
        .replace("[:]//", "://")
    )
    return re.sub(r"^hxxp", "http", out, flags=re.IGNORECASE)


def is_allowlisted(host: str, extra: Iterable[str] = ()) -> bool:
    """Return True for allow-listed hosts (catalog list + configured allowlist)."""
    h = host.lower().rstrip(".")
    if h in ALLOWLIST_DOMAINS or any(h == s or h.endswith("." + s) for s in _ALLOW_SUFFIXES):
        return True
    return any(h == d.lower() or h.endswith("." + d.lower()) for d in extra if d)


_NON_EXTERNAL_V4: Final = tuple(
    ipaddress.ip_network(n)
    for n in (
        "0.0.0.0/8",
        "10.0.0.0/8",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "224.0.0.0/4",
        "255.255.255.255/32",
    )
)


def ipv6_indicator(value: str) -> str | None:
    """Compressed form of a global IPv6 address that looks like an indicator, else ``None``.

    Requires three or more non-empty groups and a digit so C++ scopes such as
    ``Face::Add`` or MAC-like ``de:ad:be`` fragments are not reported.
    """
    groups = [g for g in value.split(":") if g]
    if len(groups) < 3 or not any(c.isdigit() for c in value):
        return None
    try:
        ip = ipaddress.IPv6Address(value)
    except ValueError:
        return None
    if ip.ipv4_mapped is not None or not is_external_ip(str(ip)):
        return None
    return ip.compressed


def hash_indicator(value: str) -> str | None:
    """Lower-cased MD5/SHA-1/SHA-256 when ``value`` looks like a real digest, else ``None``.

    A digest is written in one case and its bytes are spread evenly: about
    6/16 of the characters are letters and about a quarter of the bytes are
    below ``0x40``. Runs such as ``0000…``, ``0123456789abcdef…`` tables and
    hex-encoded small integers (PDF glyph/width arrays, ``07051406060b…``) are
    rejected.
    """
    if len(value) not in (32, 40, 64) or not (value.islower() or value.isupper()):
        return None
    low = value.lower()
    letters = sum(not c.isdigit() for c in low)
    if not 0.15 <= letters / len(low) <= 0.7 or len(set(low)) < 10:
        return None
    if "0123456789abcdef" in low or "fedcba9876543210" in low:
        return None
    small = sum(low[i] in "0123" for i in range(0, len(low), 2))
    if small * 2 > len(low) * 0.65:  # >65 % of bytes < 0x40 (random: ~25 %)
        return None
    return low


def is_external_ip(value: str | int) -> bool:
    """True unless the address is RFC1918, loopback, link-local, unspecified or multicast.

    Documentation ranges (RFC 5737) count as external on purpose: test
    fixtures use them as stand-ins for public addresses (catalog 11.1).
    """
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv4Address):
        return not any(ip in net for net in _NON_EXTERNAL_V4)
    return not (
        ip.is_loopback or ip.is_link_local or ip.is_private or ip.is_unspecified or ip.is_multicast
    )


def mask_secret(value: str, start: int, end: int) -> str:
    """Replace ``value[start:end]`` by ``<secret:N>`` (N = masked length)."""
    return f"{value[:start]}<secret:{end - start}>{value[end:]}"


_TG_TOKEN_SECRET: Final = re.compile(r":AA[A-Za-z0-9_-]{33}")
_WEBHOOK_SECRET: Final = re.compile(r"/[A-Za-z0-9_-]{20,70}$")


def secret_value(pattern_id: str, matched: str) -> str:
    """Canonical masked evidence value for STR-005 tokens (reused by NET-006)."""
    if pattern_id == sp.TELEGRAM_TOKEN.id:
        m = _TG_TOKEN_SECRET.search(matched)
        return "telegram bot token " + (
            mask_secret(matched, m.start() + 1, m.end()) if m else f"<secret:{len(matched)}>"
        )
    if pattern_id == sp.TELEGRAM_API.id:
        cut = matched.lower().find("/bot") + 4
        return mask_secret(matched, cut, len(matched)) if cut < len(matched) else matched
    m = _WEBHOOK_SECRET.search(matched)
    return mask_secret(matched, m.start() + 1, m.end()) if m else matched


def pattern_evidence(
    ctx: CheckContext,
    pats: Sequence[Pat],
    idx: TextIndex | None = None,
) -> tuple[list[Hit], list[Evidence], TextIndex]:
    """Run ``pats`` over the text view; return hits, evidence and the index."""
    index = idx or text_index(ctx.model(TEXT))
    hits = list(search_all(index, pats, ctx))
    return hits, [hit_evidence(index, h, ctx) for h in hits], index


def ransom_note_hits(
    idx: TextIndex, ctx: CheckContext, window: int = 4096
) -> list[tuple[str, Hit]]:
    """Return class-tagged hits inside 4 KB windows holding >= 2 indicator classes (STR-020)."""
    tagged: list[tuple[str, Hit]] = []
    for cls, pat in sp.RANSOM_CLASSES.items():
        tagged.extend((cls, h) for h in search_all(idx, (pat,), ctx))
    tagged.sort(key=lambda t: t[1].pos)
    keep: dict[int, tuple[str, Hit]] = {}
    lo = 0
    for hi in range(len(tagged)):
        while tagged[hi][1].pos - tagged[lo][1].pos > window:
            lo += 1
        group = tagged[lo : hi + 1]
        if len({c for c, _ in group}) >= 2:
            keep.update({h.pos: (c, h) for c, h in group})
    return [keep[k] for k in sorted(keep)]
