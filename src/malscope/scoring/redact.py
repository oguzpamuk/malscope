r"""Ordered masking pipeline for the AI copy of untrusted text (AIS §3.4, NFR-04, SEC-61).

Steps (applied in this order to every evidence value, file name and path):

1. control/bidi/zero-width characters made visible (``safety.text.escape_invisible``)
2. Unicode NFKC + whitespace collapse
3. e-mail -> ``a***@c***.com.tr``
4. user profile paths -> ``C:\\Users\\<USER>\\`` / ``/home/<USER>/``
5. ``DOMAIN\\user`` and ``user@REALM`` -> ``<USER>``
6. internal IPs (RFC1918, CGNAT, link-local, loopback) -> ``<INTERNAL_IP>``
7. org keywords -> ``<ORG>``; internal domains -> ``<INTERNAL_HOST>``
8. phone numbers -> ``<PHONE>``; Luhn-valid 13-19 digit runs -> ``<CARD>``; checksum-valid
   TCKN -> ``<TCKN>``; mod-97-valid IBAN (TR and others) -> ``<IBAN>`` (SECBUG-09)
9. secrets (``*password*=``/``*secret*=``/``*token*=``/``*api_key*=`` incl. prefixed keys such
   as ``db_password``, ``client_secret``, ``aws_secret_access_key``; ``Authorization:``,
   ``AKIA…``, JWT, ``sk-ant-…``) -> ``<SECRET:len=N>``; PEM private keys -> ``<PRIVATE_KEY>``
10. URL query string and fragment removed
11. IOC defang (``safety.defang``)

Truncation (step 12) and JSON encapsulation (step 13) are done by
``scoring.summary``. Masking only touches the AI copy; the report keeps raw
values. :meth:`Redactor.leak_check` is the fail-closed final audit (SEC-61).
The pipeline is idempotent (tested).
"""

from __future__ import annotations

import ipaddress
import re
import unicodedata
from collections import Counter
from collections.abc import Callable, Iterable, Mapping
from typing import Final

from malscope.config.schema import RedactionConfig
from malscope.safety.defang import defang
from malscope.safety.text import escape_invisible

__all__ = ["REDACTION_STEPS", "Redactor"]

REDACTION_STEPS: Final = (
    "control",
    "normalize",
    "email",
    "user_path",
    "username",
    "internal_ip",
    "org",
    "phone_card",
    "secret",
    "url_query",
    "defang",
)

_WS_RE: Final = re.compile(r"[ \t]{2,}")
_EMAIL_RE: Final = re.compile(
    r"(?i)(?<![\w.%+-])([a-z0-9][a-z0-9._%+-]{0,63})@([a-z0-9-]+)((?:\.[a-z0-9-]+)*\.[a-z]{2,24})\b"
)
_WIN_USER_RE: Final = re.compile(
    r"(?i)((?:\b[a-z]:|\\\\[^\\/\s]{1,64})\\+(?:[^\\/<>:\"|?*\r\n]{1,64}\\+)?"
    r"(?:users|documents and settings|profiles?|home|homes|userdata)\\+)"
    r"(?!<USER>)([^\\/<>:\"|?*\r\n]{1,64})(?=\\|$)"
)
_NIX_USER_RE: Final = re.compile(r"(/(?:home|Users)/)(?!<USER>)([^/\s<>:\"'|]{1,64})(?=/|$|\s)")
_DOMAIN_USER_RE: Final = re.compile(
    r"(?<![\w\\:/.])(?!HK(?:LM|CU|CR|U|CC)\\|HKEY_|BUILTIN\\|AUTHORITY\\)"
    r"([A-Z][A-Z0-9-]{1,14})\\([A-Za-z][A-Za-z0-9._-]{0,30})(?![\w\\.-])"
)
_REALM_USER_RE: Final = re.compile(
    r"(?<![\w.])([A-Za-z][\w.-]{0,30})@([A-Z][A-Z0-9-]*(?:\.[A-Z0-9-]+)+)(?![\w.])"
)
_IPV4_RE: Final = re.compile(r"(?<![\w.])((?:\d{1,3}\.){3}\d{1,3})(?![\w]|\.\d)")
_IPV6_RE: Final = re.compile(
    r"(?i)(?<![\w:])((?:fe80|fc[0-9a-f]{2}|fd[0-9a-f]{2}):[0-9a-f:]{2,39}|::1)(?![\w:])"
)
_PHONE_RE: Final = re.compile(
    r"(?<![\w+])(\+\d{1,3}[ .-]?\(?\d{2,4}\)?(?:["
    r" .-]?\d{2,4}){2,4}|\(\d{3}\)\s?\d{3}[ .-]\d{4})(?!\w)"
)
_CARD_RE: Final = re.compile(r"(?<![\w-])(\d(?:[ -]?\d){12,18})(?![\w-])")
_SECRET_KV_RE: Final = re.compile(
    r"(?i)(?<![<A-Za-z0-9_])([A-Za-z0-9_.-]{0,32}?(?:password|passwd|pwd|pass|secret|api[_-]?key"
    r"|apikey|token|access[_-]?key|private[_-]?key|credential)[A-Za-z0-9_-]{0,32})"
    r"(\s*[:=]\s*)(?!<SECRET)(\"[^\"]{1,256}\"|'[^']{1,256}'|[^\s&;,\"']{1,256})"
)
_PEM_RE: Final = re.compile(
    r"-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY-----[\s\S]{0,16384}?"
    r"(?:-----END [A-Z0-9 ]{0,40}PRIVATE KEY-----|$)"
)
_TCKN_RE: Final = re.compile(r"(?<![\w.+-])([1-9]\d{10})(?![\w.])")
_IBAN_RE: Final = re.compile(
    r"(?i)(?<![A-Za-z0-9])([A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,4})?)"
    r"(?![A-Za-z0-9])"
)
_AUTH_RE: Final = re.compile(
    r"(?i)\b(authorization\s*:\s*)(?!(?:(?:bearer|basic)\s+)?<SECRET)"
    r"(?:(bearer|basic)\s+)?([^\s,;\"']{4,512})"
)
_SECRET_TOKEN_RE: Final = re.compile(
    r"\b(AKIA[0-9A-Z]{16}|eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}"
    r"|sk-ant-[A-Za-z0-9_-]{8,}|gh[pousr]_[A-Za-z0-9]{20,}|xox[abpr]-[A-Za-z0-9-]{10,})"
)
_URL_QUERY_RE: Final = re.compile(r"(?i)\b((?:h[tx]{2}ps?|ftp|fxp)://[^\s?#\"'<>]+)[?#][^\s\"']*")

_PLACEHOLDER_RE: Final = re.compile(r"<[A-Z_]+(?::len=\d+)?>")
_INTERNAL_V4: Final = tuple(
    ipaddress.ip_network(n)
    for n in (
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "100.64.0.0/10",
        "169.254.0.0/16",
        "127.0.0.0/8",
    )
)


def _luhn_ok(digits: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch)
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def _tckn_ok(digits: str) -> bool:
    """Turkish national id checksum (digits 10 and 11)."""
    if len(digits) != 11 or not digits.isdigit() or digits[0] == "0":
        return False
    d = [int(c) for c in digits]
    tenth = ((d[0] + d[2] + d[4] + d[6] + d[8]) * 7 - (d[1] + d[3] + d[5] + d[7])) % 10
    return tenth == d[9] and sum(d[:10]) % 10 == d[10]


def _iban_ok(text: str) -> bool:
    """ISO 13616 mod-97 check (``TR`` must be 26 characters)."""
    iban = text.replace(" ", "").upper()
    if not 15 <= len(iban) <= 34 or (iban.startswith("TR") and len(iban) != 26):
        return False
    moved = iban[4:] + iban[:4]
    try:
        return int("".join(str(int(c, 36)) for c in moved)) % 97 == 1
    except ValueError:
        return False


def _is_internal_v4(text: str) -> bool:
    try:
        addr = ipaddress.ip_address(text)
    except ValueError:
        return False
    return any(addr in net for net in _INTERNAL_V4)


def _unmasked_kv(text: str) -> bool:
    """A ``key=value`` secret whose value is not a placeholder (SECBUG-09)."""
    return any(m.group(3).strip("\"'") not in ("", " ") for m in _SECRET_KV_RE.finditer(text))


def _pii_leaks(text: str) -> set[str]:
    """Checksum-valid TCKN/IBAN/card numbers still present (fail closed, SECBUG-09)."""
    found: set[str] = set()
    if any(_tckn_ok(m.group(1)) for m in _TCKN_RE.finditer(text)):
        found.add("tckn")
    if any(_iban_ok(m.group(1)) for m in _IBAN_RE.finditer(text)):
        found.add("iban")
    for m in _CARD_RE.finditer(text):
        digits = re.sub(r"\D", "", m.group(1))
        if 13 <= len(digits) <= 19 and _luhn_ok(digits):
            found.add("card")
    return found


class Redactor:
    """Stateful masking pipeline; counts every replacement per category.

    Args:
        config: ``[redaction]`` settings (org keywords, internal domains).
        enabled: ``redaction.enabled``; if False only control escaping,
            URL-query removal and defang run (they are safety, not privacy).
        disabled_steps: Test hook (ST-66) to switch off individual steps so
            that :meth:`leak_check` can be shown to fail closed.
        extra_secrets: Known secret values that must never leave (API key).
        home_dirs: Analyst home directories to treat as leaks.
    """

    def __init__(
        self,
        config: RedactionConfig | None = None,
        *,
        enabled: bool | None = None,
        disabled_steps: Iterable[str] = (),
        extra_secrets: Iterable[str] = (),
        home_dirs: Iterable[str] = (),
    ) -> None:
        self.config = config or RedactionConfig()
        self.enabled = self.config.enabled if enabled is None else enabled
        self.disabled = frozenset(disabled_steps)
        self.counts: Counter[str] = Counter()
        self._secrets = tuple(s for s in extra_secrets if s)
        self._homes = tuple(h.rstrip("/\\") for h in home_dirs if len(h.rstrip("/\\")) > 1)
        self._org_re = self._words_re(self.config.org_keywords)
        self._host_re = self._hosts_re(self.config.internal_domains)
        privacy: tuple[tuple[str, Callable[[str], str]], ...] = (
            ("email", self._email),
            ("user_path", self._user_path),
            ("username", self._username),
            ("internal_ip", self._internal_ip),
            ("org", self._org),
            ("phone_card", self._phone_card),
            ("secret", self._secret),
        )
        steps: list[tuple[str, Callable[[str], str]]] = [
            ("control", lambda s: escape_invisible(s)),
            ("normalize", self._normalize),
        ]
        if self.enabled:
            steps.extend(privacy)
        else:
            steps.append(("secret", self._secret))
        steps.extend([("url_query", self._url_query), ("defang", defang)])
        self._steps = tuple((n, fn) for n, fn in steps if n not in self.disabled)

    # ------------------------------------------------------------------ #
    @staticmethod
    def _words_re(words: Iterable[str]) -> re.Pattern[str] | None:
        items = sorted({w for w in words if w.strip()}, key=len, reverse=True)
        if not items:
            return None
        return re.compile("(?i)" + "|".join(re.escape(w) for w in items))

    @staticmethod
    def _hosts_re(domains: Iterable[str]) -> re.Pattern[str] | None:
        items = sorted({d.strip(".").lower() for d in domains if d.strip(".")}, key=len)
        if not items:
            return None
        alts = "|".join(re.escape(d).replace(r"\.", r"(?:\.|\[\.\])") for d in reversed(items))
        return re.compile(rf"(?i)\b(?:[a-z0-9-]+(?:\.|\[\.\]))*(?:{alts})\b")

    def _sub(
        self, rx: re.Pattern[str], repl: Callable[[re.Match[str]], str], text: str, key: str
    ) -> str:
        def wrapped(m: re.Match[str]) -> str:
            out = repl(m)
            if out != m.group(0):
                self.counts[key] += 1
            return out

        return rx.sub(wrapped, text)

    @staticmethod
    def _normalize(text: str) -> str:
        return _WS_RE.sub(" ", unicodedata.normalize("NFKC", text))

    def _email(self, text: str) -> str:
        def repl(m: re.Match[str]) -> str:
            domain = m.group(2) + m.group(3)
            if domain.isupper():  # user@REALM (Kerberos style) is handled by the username step
                return m.group(0)
            return f"{m.group(1)[0]}***@{m.group(2)[0]}***{m.group(3)}"

        return self._sub(_EMAIL_RE, repl, text, "email")

    def _user_path(self, text: str) -> str:
        out = self._sub(_WIN_USER_RE, lambda m: f"{m.group(1)}<USER>", text, "user_path")
        return self._sub(_NIX_USER_RE, lambda m: f"{m.group(1)}<USER>", out, "user_path")

    def _username(self, text: str) -> str:
        out = self._sub(_DOMAIN_USER_RE, lambda m: "<USER>", text, "username")
        return self._sub(_REALM_USER_RE, lambda m: "<USER>", out, "username")

    def _internal_ip(self, text: str) -> str:
        out = self._sub(
            _IPV4_RE,
            lambda m: "<INTERNAL_IP>" if _is_internal_v4(m.group(1)) else m.group(0),
            text,
            "internal_ip",
        )
        return self._sub(_IPV6_RE, lambda m: "<INTERNAL_IP>", out, "internal_ip")

    def _org(self, text: str) -> str:
        out = text
        if self._host_re is not None:
            out = self._sub(self._host_re, lambda m: "<INTERNAL_HOST>", out, "internal_host")
        if self._org_re is not None:
            out = self._sub(self._org_re, lambda m: "<ORG>", out, "org")
        return out

    def _phone_card(self, text: str) -> str:
        def card(m: re.Match[str]) -> str:
            digits = re.sub(r"\D", "", m.group(1))
            return "<CARD>" if 13 <= len(digits) <= 19 and _luhn_ok(digits) else m.group(0)

        out = self._sub(
            _IBAN_RE, lambda m: "<IBAN>" if _iban_ok(m.group(1)) else m.group(0), text, "iban"
        )
        out = self._sub(_CARD_RE, card, out, "card")
        out = self._sub(
            _TCKN_RE, lambda m: "<TCKN>" if _tckn_ok(m.group(1)) else m.group(0), out, "tckn"
        )
        return self._sub(_PHONE_RE, lambda m: "<PHONE>", out, "phone")

    def _secret(self, text: str) -> str:
        out = text
        for value in self._secrets:
            if value in out:
                self.counts["secret"] += out.count(value)
                out = out.replace(value, f"<SECRET:len={len(value)}>")

        def kv(m: re.Match[str]) -> str:
            return (
                f"{m.group(1)}{m.group(2)}<SECRET:len={len(m.group(3).strip(chr(34) + chr(39)))}>"
            )

        def auth(m: re.Match[str]) -> str:
            scheme = f"{m.group(2)} " if m.group(2) else ""
            return f"{m.group(1)}{scheme}<SECRET:len={len(m.group(3))}>"

        out = self._sub(_PEM_RE, lambda m: "<PRIVATE_KEY>", out, "secret")
        out = self._sub(_AUTH_RE, auth, out, "secret")
        out = self._sub(_SECRET_KV_RE, kv, out, "secret")
        return self._sub(
            _SECRET_TOKEN_RE, lambda m: f"<SECRET:len={len(m.group(1))}>", out, "secret"
        )

    def _url_query(self, text: str) -> str:
        return self._sub(_URL_QUERY_RE, lambda m: m.group(1), text, "url_query")

    # ------------------------------------------------------------------ #
    def redact(self, text: str) -> str:
        """Apply the ordered pipeline to one untrusted string."""
        out = text
        for _, step in self._steps:
            out = step(out)
        return out

    def leak_check(self, strings: Iterable[str], serialized: str = "") -> tuple[str, ...]:
        """Return the categories of unmasked sensitive data still present (SEC-61).

        An empty tuple means the payload may be sent. Checked on the final
        (redacted) strings and on the serialised payload.
        """
        problems: set[str] = set()
        blob = "\n".join(strings)
        bare = _PLACEHOLDER_RE.sub(" ", blob)
        for m in _IPV4_RE.finditer(blob.replace("[.]", ".")):
            if _is_internal_v4(m.group(1)):
                problems.add("internal_ip")
        if _WIN_USER_RE.search(blob) or _NIX_USER_RE.search(blob):
            problems.add("user_path")
        if self.enabled and self._org_re is not None and self._org_re.search(bare):
            problems.add("org")
        for home in self._homes:
            if home in blob or home in serialized:
                problems.add("home_dir")
        for value in self._secrets:
            if value in blob or value in serialized:
                problems.add("secret")
        if _SECRET_TOKEN_RE.search(bare) or _PEM_RE.search(bare) or _unmasked_kv(bare):
            problems.add("secret")
        problems.update(_pii_leaks(bare))
        return tuple(sorted(problems))

    def snapshot(self) -> Mapping[str, int]:
        """Return the replacement counters (sorted by key)."""
        return dict(sorted(self.counts.items()))
