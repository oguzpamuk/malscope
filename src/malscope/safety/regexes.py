r"""Vetted regex and keyword registry (SEC-16, ST-30, owner WP-1).

Every regular expression applied to sample-derived text is registered here
under a stable id (``PS_DL_01``, ``ioc.url``) and is only ever executed over
*bounded* input:

* :meth:`PatternRegistry.search_text` scans fixed-size windows (64 KiB by
  default) that overlap by the pattern's maximum match width, so a pattern
  can never see more than one window at a time;
* :meth:`PatternRegistry.search_lines` caps every line at 16 KiB;
* the total input is capped (32 MiB, the text-view limit, catalog 6.4);
* ``budget.check()`` runs before every window (SEC-03 L1).

Registration rejects patterns whose maximum match width is unbounded or
larger than :data:`MAX_OVERLAP_CHARS` (use ``{m,n}`` instead of ``*``/``+``).
That keeps the per-window work linear in the window size and makes window
overlap exact. :meth:`PatternRegistry.probe` measures a pattern against the
ST-30 adversarial corpus; the security test suite runs it for every
registered pattern.

Usage in a check family's ``_patterns.py``::

    from malscope.safety.regexes import PATTERNS

    PATTERNS.register("PS_DL_01", r"downloadstring\s{0,8}\(", prefilter=("downloadstring",))
    PATTERNS.register_keywords("LOLBINS", ["cmd", "powershell", "mshta"])

Checks then call ``ctx.patterns.search_text("PS_DL_01", text, ctx.budget)``.
"""

from __future__ import annotations

import re
import time
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from typing import Any, Final

from malscope.core.errors import RegistryError
from malscope.safety.limits import Budget, Limits

#: Python 3.11+ regex parser (private, used only to compute match widths).
_sre_parse: Any = getattr(re, "_parser", None)

__all__ = [
    "DEFAULT_LINE_CHARS",
    "DEFAULT_MAX_INPUT_CHARS",
    "DEFAULT_WINDOW_CHARS",
    "MAX_OVERLAP_CHARS",
    "PATTERNS",
    "PATTERN_ID_RE",
    "PatternDefinitionError",
    "PatternRegistry",
    "PatternSpec",
    "redos_corpus",
]

#: Pattern / keyword-list id: ``PS_DL_01``, ``ioc.url``, ``LOLBINS``.
PATTERN_ID_RE: Final = re.compile(r"\A[A-Za-z][A-Za-z0-9_.]{0,63}\Z")
#: SEC-10/SEC-16: binary/text windows are 64 KiB.
DEFAULT_WINDOW_CHARS: Final = 64 * 1024
#: SEC-16: line-based scans look at most at 16 KiB per line.
DEFAULT_LINE_CHARS: Final = 16 * 1024
#: SEC-16: window overlap (= longest possible match) is at most 4 KiB.
MAX_OVERLAP_CHARS: Final = 4096
#: Catalog 6.4: the text view is at most 32 MiB.
DEFAULT_MAX_INPUT_CHARS: Final = 32 * 1024 * 1024
#: Hard cap of matches yielded by a single search call.
DEFAULT_MAX_RESULTS: Final = 10_000
_LINES_PER_BUDGET_CHECK: Final = 256


class PatternDefinitionError(RegistryError):
    """A pattern violates the SEC-16 authoring rules (raised at import time)."""


@dataclass(frozen=True, slots=True)
class PatternSpec:
    """A registered, compiled pattern.

    Attributes:
        id: Stable pattern id (reported in ``Evidence.pattern_id``).
        regex: Compiled expression.
        max_match: Longest possible match in characters (= window overlap).
        prefilter: Cheap substrings; a window is searched only if it contains
            at least one of them (lower-cased when the pattern ignores case).
        description: Optional English note.
    """

    id: str
    regex: re.Pattern[str]
    max_match: int
    prefilter: tuple[str, ...] = ()
    description: str = ""

    @property
    def ignore_case(self) -> bool:
        """True if the pattern was compiled with ``re.IGNORECASE``."""
        return bool(self.regex.flags & re.IGNORECASE)

    def prefilter_hit(self, window: str) -> bool:
        """Return True if ``window`` may contain a match (always True without prefilter)."""
        if not self.prefilter:
            return True
        hay = window.lower() if self.ignore_case else window
        return any(token in hay for token in self.prefilter)


def _max_width(pattern: str, flags: int) -> int | None:
    """Return the maximum match width of ``pattern`` or ``None`` if unknown."""
    if _sre_parse is None:  # pragma: no cover
        return None
    try:
        width: int = _sre_parse.parse(pattern, flags).getwidth()[1]
    except (re.error, OverflowError, RecursionError):
        return None
    return width


class PatternRegistry:
    """Id -> compiled pattern registry with bounded, windowed search helpers.

    Implements the :class:`~malscope.core.context.PatternSource` protocol.

    Args:
        window_chars: Window size for :meth:`search_text`.
        line_chars: Per-line cap for :meth:`search_lines`.
        max_input_chars: Total input cap per call.
        max_results: Default cap of yielded matches per call.
    """

    def __init__(
        self,
        *,
        window_chars: int = DEFAULT_WINDOW_CHARS,
        line_chars: int = DEFAULT_LINE_CHARS,
        max_input_chars: int = DEFAULT_MAX_INPUT_CHARS,
        max_results: int = DEFAULT_MAX_RESULTS,
    ) -> None:
        if window_chars <= 2 * MAX_OVERLAP_CHARS:
            raise ValueError("window_chars must exceed twice MAX_OVERLAP_CHARS")
        self.window_chars = window_chars
        self.line_chars = line_chars
        self.max_input_chars = max_input_chars
        self.max_results = max_results
        self._patterns: dict[str, PatternSpec] = {}
        self._keywords: dict[str, frozenset[str]] = {}

    # ------------------------------------------------------------------ #
    # Registration
    # ------------------------------------------------------------------ #

    def register(
        self,
        pattern_id: str,
        pattern: str,
        *,
        flags: int = re.IGNORECASE,
        max_match: int | None = None,
        max_len: int | None = None,
        prefilter: Iterable[str] = (),
        description: str = "",
    ) -> PatternSpec:
        """Compile and register ``pattern`` under ``pattern_id``.

        The catalog convention is case-insensitive matching, hence the
        ``re.IGNORECASE`` default; pass ``flags=0`` for case-sensitive patterns.

        Args:
            pattern_id: Stable id (:data:`PATTERN_ID_RE`).
            pattern: Regular expression with bounded quantifiers only.
            flags: ``re`` flags.
            max_match: Longest possible match (defaults to the computed width).
            max_len: Alias of ``max_match`` (05_ARCHITECTURE 7.7 wording).
            prefilter: Literal substrings, one of which every match contains.
            description: Optional English note.

        Raises:
            RegistryError: Duplicate id.
            PatternDefinitionError: Invalid id/pattern, unbounded or too wide.
        """
        if not PATTERN_ID_RE.match(pattern_id):
            raise PatternDefinitionError(f"invalid pattern id {pattern_id!r}")
        if pattern_id in self._patterns:
            raise RegistryError(f"duplicate pattern id {pattern_id!r}")
        try:
            compiled = re.compile(pattern, flags)
        except re.error as exc:
            raise PatternDefinitionError(f"{pattern_id}: invalid regex ({exc})") from exc
        limit = self._resolve_max_match(pattern_id, pattern, flags, max_match or max_len)
        tokens = tuple(t.lower() if flags & re.IGNORECASE else t for t in prefilter)
        if any(not t for t in tokens):
            raise PatternDefinitionError(f"{pattern_id}: empty prefilter token")
        spec = PatternSpec(pattern_id, compiled, limit, tokens, description)
        self._patterns[pattern_id] = spec
        return spec

    @staticmethod
    def _resolve_max_match(pattern_id: str, pattern: str, flags: int, declared: int | None) -> int:
        width = _max_width(pattern, flags)
        if width is not None and width > MAX_OVERLAP_CHARS:
            raise PatternDefinitionError(
                f"{pattern_id}: maximum match width is unbounded or > {MAX_OVERLAP_CHARS}; "
                "use bounded quantifiers such as {1,253} instead of * or + (SEC-16)"
            )
        if declared is not None:
            if not 0 < declared <= MAX_OVERLAP_CHARS:
                raise PatternDefinitionError(f"{pattern_id}: max_match out of range")
            if width is not None and declared < width:
                raise PatternDefinitionError(
                    f"{pattern_id}: max_match {declared} < computed width {width}"
                )
            return declared
        if width is None:  # pragma: no cover - parser unavailable
            raise PatternDefinitionError(f"{pattern_id}: max_match is required")
        return max(width, 1)

    def register_keywords(self, list_id: str, words: Iterable[str]) -> frozenset[str]:
        """Register a named keyword list (stored lower-cased).

        Raises:
            RegistryError: Duplicate id.
            PatternDefinitionError: Invalid id or empty word.
        """
        if not PATTERN_ID_RE.match(list_id):
            raise PatternDefinitionError(f"invalid keyword list id {list_id!r}")
        if list_id in self._keywords:
            raise RegistryError(f"duplicate keyword list {list_id!r}")
        items = frozenset(w.lower() for w in words)
        if "" in items:
            raise PatternDefinitionError(f"{list_id}: empty keyword")
        self._keywords[list_id] = items
        return items

    # ------------------------------------------------------------------ #
    # Lookup
    # ------------------------------------------------------------------ #

    def get(self, pattern_id: str) -> PatternSpec:
        """Return a registered pattern.

        Raises:
            RegistryError: Unknown id.
        """
        try:
            return self._patterns[pattern_id]
        except KeyError as exc:
            raise RegistryError(f"unknown pattern {pattern_id!r}") from exc

    def __contains__(self, pattern_id: object) -> bool:
        return pattern_id in self._patterns

    def __len__(self) -> int:
        return len(self._patterns)

    def ids(self) -> tuple[str, ...]:
        """Sorted pattern ids."""
        return tuple(sorted(self._patterns))

    def keyword_ids(self) -> tuple[str, ...]:
        """Sorted keyword-list ids."""
        return tuple(sorted(self._keywords))

    def keywords(self, list_id: str) -> frozenset[str]:
        """Return a registered keyword list.

        Raises:
            RegistryError: Unknown list id (typos must fail loudly).
        """
        try:
            return self._keywords[list_id]
        except KeyError as exc:
            raise RegistryError(f"unknown keyword list {list_id!r}") from exc

    # ------------------------------------------------------------------ #
    # Bounded search
    # ------------------------------------------------------------------ #

    def search_text(
        self,
        pattern_id: str,
        text: str,
        budget: Budget,
        *,
        max_results: int | None = None,
    ) -> Iterator[tuple[int, str]]:
        """Yield ``(offset, match)`` over overlapping, bounded windows of ``text``.

        Matches are non-overlapping and reported once even if they fall into
        the overlap of two windows. Input beyond ``max_input_chars`` is ignored.
        """
        spec = self.get(pattern_id)
        cap = self.max_results if max_results is None else max_results
        n = min(len(text), self.max_input_chars)
        overlap = spec.max_match
        start = 0
        resume_at = 0
        emitted = 0
        while start < n:
            budget.check()
            end = min(start + self.window_chars, n)
            last = end >= n
            boundary = n if last else end - overlap
            if spec.prefilter_hit(text[start:end]):
                for m in spec.regex.finditer(text, start, end):
                    if m.start() >= boundary:
                        break
                    if m.start() < resume_at or m.end() == m.start():
                        continue
                    yield m.start(), m.group(0)
                    resume_at = m.end()
                    emitted += 1
                    if emitted >= cap:
                        return
            if last:
                return
            start = boundary

    def search_lines(
        self,
        pattern_id: str,
        text: str,
        budget: Budget,
        *,
        max_results: int | None = None,
    ) -> Iterator[tuple[int, str]]:
        """Yield ``(offset, match)`` line by line; each line is capped at ``line_chars``."""
        spec = self.get(pattern_id)
        cap = self.max_results if max_results is None else max_results
        n = min(len(text), self.max_input_chars)
        pos = 0
        emitted = 0
        lines = 0
        while pos < n:
            if lines % _LINES_PER_BUDGET_CHECK == 0:
                budget.check()
            lines += 1
            nl = text.find("\n", pos, n)
            line_end = n if nl < 0 else nl
            stop = min(line_end, pos + self.line_chars)
            if stop > pos and spec.prefilter_hit(text[pos:stop]):
                for m in spec.regex.finditer(text, pos, stop):
                    if m.end() == m.start():
                        continue
                    yield m.start(), m.group(0)
                    emitted += 1
                    if emitted >= cap:
                        return
            pos = line_end + 1

    def first(
        self, pattern_id: str, text: str, budget: Budget | None = None
    ) -> tuple[int, str] | None:
        """Return the first windowed match of ``pattern_id`` in ``text`` or ``None``."""
        bud = budget if budget is not None else Budget(Limits())
        for item in self.search_text(pattern_id, text, bud, max_results=1):
            return item
        return None

    def probe(self, pattern_id: str, *, size: int = 1_000_000) -> float:
        """Return the worst search time (seconds) over the ST-30 corpus of ``size`` chars."""
        worst = 0.0
        budget = Budget(Limits())
        for sample in redos_corpus(size):
            t0 = time.perf_counter()
            for _ in self.search_text(pattern_id, sample, budget):
                pass
            worst = max(worst, time.perf_counter() - t0)
        return worst


def redos_corpus(size: int = 1_000_000) -> tuple[str, ...]:
    """Return the ST-30 adversarial inputs, each about ``size`` characters long."""
    return (
        "a" * size + "!",
        "a." * (size // 2),
        "http://" + "a" * size,
        "@" * size,
        "=" * size,
        "%41" * (size // 3),
        " " * size,
        "\\" * size,
    )


#: Process-wide registry used by checks (``ctx.patterns``) and scoring/injection.
PATTERNS: Final = PatternRegistry()
