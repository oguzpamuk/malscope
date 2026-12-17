"""Vetted, pre-compiled regex constants shared by the WP-3 check families.

WP-1's ``safety.regexes.PatternRegistry`` is the long-term home of every
pattern (SEC-16). Until it lands, the GEN/STR/PE/NET/ELF families declare
their patterns here through :func:`register`, which keeps the same shape
(``id``, pattern, flags, ``max_len``) so the migration is mechanical.

Safety rules enforced by review and by ``tests/checks/*/test_*_redos.py``:

* only bounded quantifiers (``{n,m}``) or single-class ``+`` runs that cannot
  overlap; no nested ambiguous quantifiers;
* every search goes through :meth:`Pat.finditer`, which scans the input in
  bounded windows, calls ``budget.check()`` per window and caps the number
  of matches.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass
from typing import TYPE_CHECKING, Final

if TYPE_CHECKING:
    from malscope.safety.limits import Budget

__all__ = [
    "DEFAULT_WINDOW",
    "MAX_MATCHES",
    "MAX_TEXT_CHARS",
    "REGISTRY",
    "Pat",
    "register",
]

#: Characters scanned per window (each window gets ``max_len`` overlap).
DEFAULT_WINDOW: Final = 256 * 1024
#: Regexes run on at most the first 32 MB of a text view (catalog 6.4).
MAX_TEXT_CHARS: Final = 32 * 1024 * 1024
#: Hard cap of matches yielded per pattern and call.
MAX_MATCHES: Final = 10_000


@dataclass(frozen=True, slots=True)
class Pat:
    """A registered pattern.

    Attributes:
        id: Stable pattern id (``UPPER_SNAKE_NN``), written to ``Evidence.pattern_id``.
        regex: Compiled expression.
        max_len: Upper bound of a match length; used as window overlap.
    """

    id: str
    regex: re.Pattern[str]
    max_len: int

    def finditer(
        self,
        text: str,
        budget: Budget | None = None,
        *,
        start: int = 0,
        end: int | None = None,
        window: int = DEFAULT_WINDOW,
        limit: int = MAX_MATCHES,
    ) -> Iterator[tuple[int, str]]:
        """Yield ``(position, matched_text)`` for non-overlapping matches.

        The text is scanned in windows of ``window`` characters plus
        ``max_len`` overlap; matches are de-duplicated across windows.
        """
        stop = min(len(text) if end is None else min(end, len(text)), MAX_TEXT_CHARS)
        pos = max(0, start)
        last_end = -1
        found = 0
        while pos < stop:
            if budget is not None:
                budget.check()
            wend = min(stop, pos + window)
            for m in self.regex.finditer(text, pos, min(stop, wend + self.max_len)):
                if m.start() >= wend:
                    break
                if m.start() < last_end or m.end() == m.start():
                    continue
                last_end = m.end()
                yield m.start(), m.group(0)
                found += 1
                if found >= limit:
                    return
            pos = wend

    def search(self, text: str) -> re.Match[str] | None:
        """Search a short, already bounded string (e.g. a single name)."""
        return self.regex.search(text, 0, min(len(text), MAX_TEXT_CHARS))


#: Every pattern registered by the WP-3 families (ReDoS tests iterate this).
REGISTRY: dict[str, Pat] = {}


def register(
    pattern_id: str,
    pattern: str,
    *,
    flags: int = re.IGNORECASE,
    max_len: int = 512,
) -> Pat:
    """Compile and register a pattern under a unique id.

    Raises:
        ValueError: On a duplicate id.
    """
    if pattern_id in REGISTRY:
        raise ValueError(f"duplicate pattern id {pattern_id}")
    pat = Pat(pattern_id, re.compile(pattern, flags), max_len)
    REGISTRY[pattern_id] = pat
    return pat
