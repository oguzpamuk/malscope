"""Secret holder and log redaction (FR-46, SEC-70..74, owner WP-5).

:class:`SecretValue` never reveals its value through ``repr``/``str``/format.
:class:`SecretRedactingFilter` is attached to the root logger by ``logs.py``
(WP-1) and replaces known secret values and well-known secret patterns in the
message, its arguments and exception text with ``<redacted>``.
"""

from __future__ import annotations

import base64
import logging
import re
import urllib.parse
from collections.abc import Iterable
from typing import Final

__all__ = ["REDACTED", "SECRET_PATTERNS", "SecretRedactingFilter", "SecretValue", "redact_secrets"]

REDACTED: Final = "<redacted>"

#: Patterns that are redacted even when the concrete value is unknown.
SECRET_PATTERNS: Final[tuple[re.Pattern[str], ...]] = (
    re.compile(r"sk-ant-[A-Za-z0-9_\-]{6,}"),
    re.compile(r"(?i)(authorization\s*[:=]\s*)(?:bearer\s+)?[^\s,;]+"),
    re.compile(r"(?i)(x-api-key\s*[:=]\s*)[^\s,;]+"),
)


class SecretValue:
    """Opaque wrapper around a secret string (API key, HMAC key).

    The value is only available through :meth:`reveal`, which callers use at
    the last moment (building the HTTP header). Equality is not defined to
    avoid timing-unsafe comparisons in user code.
    """

    __slots__ = ("_source", "_value")

    def __init__(self, value: str, source: str = "") -> None:
        if not value:
            raise ValueError("empty secret")
        self._value = value
        self._source = source

    @property
    def source(self) -> str:
        """Name of the environment variable the secret came from."""
        return self._source

    def reveal(self) -> str:
        """Return the raw secret. Never log or persist the result."""
        return self._value

    def variants(self) -> tuple[str, ...]:
        """Raw, base64 and URL-encoded forms (used by the redaction filter and tests)."""
        raw = self._value
        b64 = base64.b64encode(raw.encode("utf-8")).decode("ascii")
        return (raw, b64, urllib.parse.quote(raw, safe=""))

    def __repr__(self) -> str:
        return "SecretValue(<set>)"

    __str__ = __repr__

    def __format__(self, spec: str) -> str:
        return repr(self)

    def __reduce__(self) -> str | tuple[object, ...]:
        raise TypeError("SecretValue cannot be pickled")


def redact_secrets(text: str, known: Iterable[str] = ()) -> str:
    """Replace known secret strings and secret-looking patterns with ``<redacted>``."""
    out = text
    for value in sorted({k for k in known if k}, key=len, reverse=True):
        out = out.replace(value, REDACTED)
    for pattern in SECRET_PATTERNS:
        if pattern.groups:
            out = pattern.sub(lambda m: m.group(1) + REDACTED, out)
        else:
            out = pattern.sub(REDACTED, out)
    return out


class SecretRedactingFilter(logging.Filter):
    """Logging filter that scrubs secrets from records (SEC-71)."""

    def __init__(self, secrets: Iterable[SecretValue] = ()) -> None:
        super().__init__()
        self._known: list[str] = []
        for s in secrets:
            self.add(s)

    def add(self, secret: SecretValue) -> None:
        """Register another secret value (all its encoded variants)."""
        self._known.extend(secret.variants())

    def filter(self, record: logging.LogRecord) -> bool:
        """Rewrite the record in place; always keeps the record."""
        try:
            message = record.getMessage()
        except (TypeError, ValueError):
            message = str(record.msg)
        record.msg = redact_secrets(message, self._known)
        record.args = None
        if record.exc_info and record.exc_info[1] is not None:
            record.exc_text = redact_secrets(
                logging.Formatter().formatException(record.exc_info), self._known
            )
            record.exc_info = None
        return True
