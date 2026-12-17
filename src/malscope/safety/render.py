r"""Context-specific renderers for sample- and LLM-derived text (SEC-50..56, owner WP-5).

Every function builds on :func:`malscope.safety.text.escape_invisible` (single
implementation of the visible-escape rule) and, for human-readable output,
on :func:`malscope.safety.defang.defang`. They are pure and deterministic.

Guarantees (tested):

* ``for_terminal``: no ESC, CSI (0x9b), BEL, ``\\r``, backspace, DEL, bidi or
  zero-width character survives; output length is bounded.
* ``for_html``: output is safe as HTML *element text* (``&<>"'`` escaped).
* ``for_markdown``: inline values are a code span that cannot be escaped and
  never form link or image syntax; block values use a fence longer than any
  backtick run inside.
* ``for_csv``: formula-injection prefixes are neutralised.
"""

from __future__ import annotations

import html
import re
from typing import Final, Literal

from malscope.safety.defang import defang
from malscope.safety.text import escape_invisible

__all__ = ["for_csv", "for_html", "for_markdown", "for_name", "for_terminal", "shorten"]

_MD_ESCAPE: Final = re.compile(r"([|<>\[\]!\\])")
_BACKTICK_RUN: Final = re.compile(r"`+")
_CSV_FORMULA: Final = ("=", "+", "-", "@", "\t", "\r")


def shorten(value: str, max_len: int | None) -> str:
    """Cut ``value`` to ``max_len`` characters, marking the cut with ``…[+n]``."""
    if max_len is None or len(value) <= max_len:
        return value
    rest = len(value) - max_len
    return value[:max_len] + f"…[+{rest}]"


def _prepare(value: object, *, defang_iocs: bool, keep_newlines: bool) -> str:
    text = value if isinstance(value, str) else str(value)
    text = escape_invisible(text, keep_newlines=keep_newlines)
    return defang(text) if defang_iocs else text


def for_terminal(value: object, max_len: int | None = 200, *, defang_iocs: bool = True) -> str:
    """Return a single-line, escaped, defanged string safe for a terminal (SEC-51)."""
    return shorten(_prepare(value, defang_iocs=defang_iocs, keep_newlines=False), max_len)


def for_name(value: object, max_len: int | None = 200) -> str:
    """Return a file / artifact name or path as plain, escaped, single-line text (BUG-13).

    Same escaping as :func:`for_terminal` (no control, bidi or zero-width
    character survives) and URLs, e-mail and IPv4 addresses inside the name
    are still defanged, but bare ``name.ext`` tokens are not treated as
    domains (``Module1.vba`` stays ``Module1.vba``). Callers apply their
    channel escaping (``html.escape``, Markdown code span) on top.
    """
    text = escape_invisible(value if isinstance(value, str) else str(value), keep_newlines=False)
    return shorten(defang(text, bare_domains=False), max_len)


def for_html(value: object, max_len: int | None = None, *, defang_iocs: bool = True) -> str:
    """Return text safe for HTML element content (SEC-53); never use it in attributes."""
    text = shorten(_prepare(value, defang_iocs=defang_iocs, keep_newlines=True), max_len)
    return html.escape(text, quote=True)


def _longest_backtick_run(text: str) -> int:
    return max((len(m.group(0)) for m in _BACKTICK_RUN.finditer(text)), default=0)


def for_markdown(
    value: object,
    mode: Literal["inline", "block"] = "inline",
    max_len: int | None = 300,
    *,
    defang_iocs: bool = True,
) -> str:
    r"""Render untrusted ``value`` for Markdown (SEC-54).

    ``inline``: a code span whose delimiter is longer than any backtick run in
    the value; ``| < > [ ] ! \\`` are additionally escaped and newlines removed.
    ``block``: a fenced code block with a fence longer than any backtick run.
    """
    if mode == "block":
        text = shorten(_prepare(value, defang_iocs=defang_iocs, keep_newlines=True), max_len)
        fence = "`" * max(3, _longest_backtick_run(text) + 1)
        return f"{fence}text\n{text}\n{fence}"
    text = shorten(_prepare(value, defang_iocs=defang_iocs, keep_newlines=False), max_len)
    text = _MD_ESCAPE.sub(r"\\\1", text)
    if not text:
        return "` `"
    ticks = "`" * (_longest_backtick_run(text) + 1)
    pad = " " if text.startswith("`") or text.endswith("`") or text.startswith(" ") else ""
    return f"{ticks}{pad}{text}{pad}{ticks}"


def for_csv(value: object, max_len: int | None = 1000, *, defang_iocs: bool = True) -> str:
    """Return a CSV cell value with formula-injection prefixes neutralised (SEC-56)."""
    raw = value if isinstance(value, str) else str(value)
    text = shorten(_prepare(raw, defang_iocs=defang_iocs, keep_newlines=False), max_len)
    if raw.startswith(_CSV_FORMULA) or text.startswith(_CSV_FORMULA):
        return "'" + text
    return text
