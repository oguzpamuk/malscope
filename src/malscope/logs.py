r"""Logging setup with redaction and log-injection hygiene (FR-48/49, SEC-52, SEC-71).

* Logs go to stderr; reports go to stdout or files.
* Formats: ``text`` (default) and ``json`` (one object per line, ``ensure_ascii``).
* Levels: WARNING (default), ``-v`` INFO, ``-vv`` DEBUG.
* Every record carries ``ts`` (UTC), ``level``, ``run_id``, ``stage``,
  ``artifact`` (short SHA256), ``check_id`` and ``msg``. Context fields travel
  through :mod:`contextvars` (:func:`log_context`).
* The final message is passed through :func:`~malscope.safety.text.escape_invisible`
  so a sample-derived ``\n`` can never forge a log line (ST-41), and through
  the IOC defanger when ``safety.defang`` (WP-5) is available.
* :class:`SecretRedactingFilter` replaces known secret values and secret-looking
  patterns (``sk-ant-...``, ``Authorization:``, ``x-api-key:``) in the message,
  its arguments and exception text.

Callers still follow SEC-52: ``log.info("entry %s", for_log(value))``; never a
sample-derived format string.
"""

from __future__ import annotations

import contextlib
import json
import logging
import re
import sys
import time
from collections.abc import Callable, Iterable, Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from typing import Final, TextIO

from malscope.safety.text import escape_invisible

__all__ = [
    "CONTEXT_FIELDS",
    "PINNED_LOGGERS",
    "ContextFilter",
    "JsonFormatter",
    "SecretRedactingFilter",
    "TextFormatter",
    "level_for_verbosity",
    "log_context",
    "log_stage",
    "setup_logging",
]

#: Context fields attached to every record (FR-49).
CONTEXT_FIELDS: Final = ("run_id", "stage", "artifact", "check_id")
#: Third-party loggers pinned to WARNING even with ``-vv`` (SEC-71).
PINNED_LOGGERS: Final = ("httpx", "httpcore", "anthropic", "urllib3")
_HANDLER_MARK: Final = "_malscope_handler"
_REDACTED: Final = "<redacted>"

_CTX: Final[dict[str, ContextVar[str | None]]] = {
    name: ContextVar(f"malscope_log_{name}", default=None) for name in CONTEXT_FIELDS
}

#: Secret-looking patterns (applied to log text produced by malscope itself).
_SECRET_PATTERNS: Final = (
    re.compile(r"sk-ant-[A-Za-z0-9_\-]{6,256}"),
    re.compile(r"(?i)(authorization\s{0,4}[:=]\s{0,4})(?:bearer\s{1,4})?[^\s,;'\"]{1,1024}"),
    re.compile(r"(?i)(x-api-key\s{0,4}[:=]\s{0,4})[^\s,;'\"]{1,1024}"),
    re.compile(r"(?i)(api[_-]?key\s{0,4}[:=]\s{0,4})[^\s,;'\"]{1,1024}"),
)


def _load_defang() -> Callable[[str], str] | None:
    """Return ``safety.defang.defang`` if WP-5 provides it."""
    try:
        from malscope.safety import (
            defang as _defang_mod,  # type: ignore[attr-defined,unused-ignore]
        )
    except ImportError:
        return None
    fn = getattr(_defang_mod, "defang", None)
    return fn if callable(fn) else None


@contextmanager
def log_context(**fields: str | None) -> Iterator[None]:
    """Bind context fields (``run_id``, ``stage``, ``artifact``, ``check_id``) for a block.

    Raises:
        KeyError: On an unknown field name.
    """
    tokens = [(_CTX[name], _CTX[name].set(value)) for name, value in fields.items()]
    try:
        yield
    finally:
        for var, token in reversed(tokens):
            var.reset(token)


@contextmanager
def log_stage(logger: logging.Logger, stage: str) -> Iterator[None]:
    """Bind ``stage`` and log the stage duration at INFO (FR-49)."""
    t0 = time.perf_counter()
    with log_context(stage=stage):
        try:
            yield
        finally:
            logger.info("stage %s finished in %d ms", stage, (time.perf_counter() - t0) * 1000)


class ContextFilter(logging.Filter):
    """Attach the current context fields to each record (``-`` when unset)."""

    def filter(self, record: logging.LogRecord) -> bool:
        """Populate missing context attributes; never drops a record."""
        for name, var in _CTX.items():
            if not hasattr(record, name):
                setattr(record, name, var.get() or "-")
        return True


class SecretRedactingFilter(logging.Filter):
    """Replace secret values and secret-looking patterns with ``<redacted>`` (SEC-71).

    The filter formats the message (``msg % args``) first, so secrets passed
    as arguments are also caught, then clears ``args``.

    Args:
        secrets: Known secret values (e.g. the resolved API key).
    """

    def __init__(self, secrets: Iterable[str] = ()) -> None:
        super().__init__()
        self._secrets: list[str] = []
        for value in secrets:
            self.add_secret(value)

    def add_secret(self, value: str) -> None:
        """Register another secret value (values shorter than 4 chars are ignored)."""
        if len(value) >= 4 and value not in self._secrets:
            self._secrets.append(value)
            self._secrets.sort(key=len, reverse=True)

    def redact(self, text: str) -> str:
        """Return ``text`` with every known secret and secret pattern masked."""
        for value in self._secrets:
            text = text.replace(value, _REDACTED)
        for pattern in _SECRET_PATTERNS:
            text = pattern.sub(
                lambda m: (m.group(1) if m.re.groups else "") + _REDACTED,
                text,
            )
        return text

    def filter(self, record: logging.LogRecord) -> bool:
        """Redact message, arguments, exception and stack text in place."""
        try:
            message = record.getMessage()
        except (TypeError, ValueError):
            message = f"{record.msg!s} {record.args!r}"
        record.msg = self.redact(message)
        record.args = None
        if record.exc_info and not record.exc_text:
            record.exc_text = logging.Formatter().formatException(record.exc_info)
        if record.exc_text:
            record.exc_text = self.redact(record.exc_text)
        if record.stack_info:
            record.stack_info = self.redact(record.stack_info)
        return True


def _utc_ts(record: logging.LogRecord) -> str:
    base = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(record.created))
    return f"{base}.{int(record.msecs):03d}Z"


def _short(value: str) -> str:
    """Shorten a SHA256 to 12 hex characters for the ``artifact`` field."""
    return value[:12] if len(value) == 64 else value


class _BaseFormatter(logging.Formatter):
    def __init__(self) -> None:
        super().__init__()
        self._defang = _load_defang()

    def _clean(self, text: str) -> str:
        if self._defang is not None:
            with contextlib.suppress(Exception):  # defang must never break logging
                text = self._defang(text)
        return escape_invisible(text)

    def _fields(self, record: logging.LogRecord) -> dict[str, str]:
        message = record.getMessage()
        if record.exc_info and not record.exc_text:
            record.exc_text = self.formatException(record.exc_info)
        if record.exc_text:
            message = f"{message} | {record.exc_text}"
        return {
            "ts": _utc_ts(record),
            "level": record.levelname,
            "logger": record.name,
            "run_id": str(getattr(record, "run_id", "-")),
            "stage": str(getattr(record, "stage", "-")),
            "artifact": _short(str(getattr(record, "artifact", "-"))),
            "check_id": str(getattr(record, "check_id", "-")),
            "msg": self._clean(message),
        }


class TextFormatter(_BaseFormatter):
    """Single-line text records: ``ts LEVEL run= stage= artifact= check= msg``."""

    def format(self, record: logging.LogRecord) -> str:
        """Render one record as one line."""
        f = self._fields(record)
        return (
            f"{f['ts']} {f['level']} run={f['run_id']} stage={f['stage']} "
            f"artifact={f['artifact']} check={f['check_id']} {f['msg']}"
        )


class JsonFormatter(_BaseFormatter):
    """One JSON object per line, ``ensure_ascii=True`` (SEC-52)."""

    def format(self, record: logging.LogRecord) -> str:
        """Render one record as a JSON line."""
        return json.dumps(self._fields(record), ensure_ascii=True, sort_keys=True)


def level_for_verbosity(verbosity: int) -> int:
    """Map ``-v`` count to a level: 0 WARNING, 1 INFO, >=2 DEBUG (FR-48)."""
    if verbosity >= 2:
        return logging.DEBUG
    if verbosity == 1:
        return logging.INFO
    return logging.WARNING


def setup_logging(
    verbosity: int = 0,
    fmt: str = "text",
    *,
    stream: TextIO | None = None,
    secrets: Iterable[str] = (),
) -> SecretRedactingFilter:
    """Install malscope's stderr handler on the root logger (idempotent).

    Args:
        verbosity: ``-v`` count.
        fmt: ``text`` or ``json``.
        stream: Output stream (default ``sys.stderr``).
        secrets: Known secret values to redact.

    Returns:
        The installed redaction filter (call ``add_secret`` for late secrets).

    Raises:
        ValueError: On an unknown format.
    """
    if fmt not in ("text", "json"):
        raise ValueError(f"unknown log format {fmt!r}")
    root = logging.getLogger()
    for handler in list(root.handlers):
        if getattr(handler, _HANDLER_MARK, False):
            root.removeHandler(handler)
    redactor = SecretRedactingFilter(secrets)
    handler = logging.StreamHandler(stream if stream is not None else sys.stderr)
    setattr(handler, _HANDLER_MARK, True)
    handler.addFilter(ContextFilter())
    handler.addFilter(redactor)
    handler.setFormatter(JsonFormatter() if fmt == "json" else TextFormatter())
    root.addHandler(handler)
    root.setLevel(level_for_verbosity(verbosity))
    for name in PINNED_LOGGERS:
        logging.getLogger(name).setLevel(logging.WARNING)
    return redactor
