"""Visible-escaping primitives shared by every output context (SEC-50, owner WP-1).

Only the context-independent core lives here (``escape_invisible``,
``display_name``, ``for_log``). Context renderers (terminal, HTML, Markdown,
CSV) and IOC defanging live in ``safety.render`` / ``safety.defang`` (WP-5)
and must build on :func:`escape_invisible` so there is a single implementation.
"""

from __future__ import annotations

import base64
from typing import Final

__all__ = ["display_name", "escape_invisible", "for_log", "raw_name_b64"]

#: Bidi overrides/isolates, zero-width characters, BOM and soft hyphen.
_INVISIBLE: Final = frozenset(
    [*range(0x202A, 0x202F), *range(0x2066, 0x206A), *range(0x200B, 0x2010), 0xFEFF, 0x00AD]
)


def _escape_char(ch: str) -> str:
    cp = ord(ch)
    if cp < 0x20 or cp == 0x7F or 0x80 <= cp < 0xA0:
        return f"\\x{cp:02x}"
    if cp in _INVISIBLE:
        return f"\\u{{{cp:04X}}}"
    return ch


def escape_invisible(value: str, *, keep_newlines: bool = False) -> str:
    r"""Make C0/C1 controls, DEL, bidi and zero-width characters visible.

    ``ESC``, ``CSI`` (0x9b), ``\r`` and (unless ``keep_newlines``) ``\n``
    therefore never survive, which neutralises terminal and log injection.
    """
    out = []
    for ch in value:
        if keep_newlines and ch == "\n":
            out.append(ch)
        else:
            out.append(_escape_char(ch))
    return "".join(out)


def _shorten(value: str, max_len: int) -> str:
    if len(value) <= max_len:
        return value
    rest = len(value) - max_len
    return value[:max_len] + f"…[+{rest}]"


def display_name(raw: bytes | str, max_len: int = 255) -> str:
    """Return a safe display form of a sample-derived name (SEC-21).

    Bytes are decoded as UTF-8 with ``backslashreplace`` (SEC-49).
    """
    text = raw.decode("utf-8", "backslashreplace") if isinstance(raw, bytes) else raw
    return _shorten(escape_invisible(text), max_len)


def raw_name_b64(raw: bytes | str) -> str:
    """Return the ``name_raw`` base64 form stored next to ``name_display``."""
    data = raw.encode("utf-8", "surrogateescape") if isinstance(raw, str) else raw
    return base64.b64encode(data).decode("ascii")


def for_log(value: object, max_len: int = 120) -> str:
    """Return a single-line, escaped, bounded representation for log arguments (SEC-52).

    IOC defanging is applied by the log formatter (``safety.defang``) so this
    function stays dependency-free.
    """
    return _shorten(escape_invisible(str(value)), max_len)
