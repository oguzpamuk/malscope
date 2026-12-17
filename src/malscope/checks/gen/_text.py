r"""Text-view index: one searchable string per artifact with offset mapping (catalog 6.4).

For binary types the :class:`~malscope.core.parsed.TextView` carries extracted
strings with file offsets; they are joined with ``\n`` so a regex runs once
over the whole view and every match position maps back to the originating
string (file offset, encoding, container origin). For text types
``TextView.text`` is authoritative and positions are character offsets
(reported with a line number).

The index is memoised for the most recent view (identity-checked), so the 26
STR checks of one artifact share a single join.
"""

from __future__ import annotations

import bisect
import itertools
from collections.abc import Iterable, Iterator
from dataclasses import dataclass

from malscope.checks.gen._base import ev, string_kind
from malscope.checks.gen._regex import MAX_TEXT_CHARS, Pat
from malscope.core.context import CheckContext
from malscope.core.enums import EvidenceForm, EvidenceKind, LocationKind
from malscope.core.models import Evidence
from malscope.core.parsed import TextView

__all__ = ["Hit", "TextIndex", "hit_evidence", "search_all", "text_index"]


@dataclass(frozen=True, slots=True)
class Hit:
    """One pattern match in the text view."""

    pattern_id: str
    value: str
    pos: int
    end: int


class TextIndex:
    """Joined text plus position -> origin mapping."""

    __slots__ = ("_starts", "_strings", "text")

    def __init__(self, view: TextView, max_chars: int = MAX_TEXT_CHARS) -> None:
        self._strings = view.strings
        if view.strings:
            values = [s.value for s in view.strings]
            joined = (
                view.text if len(view.text) == sum(map(len, values)) + len(values) - 1 else None
            )
            self.text = (joined if joined is not None else "\n".join(values))[:max_chars]
            self._starts: list[int] | None = list(
                itertools.accumulate((len(v) + 1 for v in values[:-1]), initial=0)
            )
        else:
            self.text = view.text[:max_chars]
            self._starts = None

    @property
    def is_binary(self) -> bool:
        """True if positions map to extracted strings (binary types)."""
        return self._starts is not None

    def locate(self, pos: int) -> tuple[int, LocationKind, int | None, str | None]:
        """Return ``(offset, location_kind, line, origin)`` for a text position."""
        if self._starts is None:
            line = self.text.count("\n", 0, pos) + 1
            return pos, LocationKind.TEXT_LINE, line, None
        i = bisect.bisect_right(self._starts, pos) - 1
        s = self._strings[i]
        delta = pos - self._starts[i]
        width = 2 if s.encoding == "utf16le" else 1
        return s.offset + delta * width, LocationKind.OFFSET, None, s.origin


_CACHE: list[tuple[TextView, TextIndex]] = []


def text_index(view: TextView) -> TextIndex:
    """Return the (memoised) index for ``view``."""
    for cached_view, index in _CACHE:
        if cached_view is view:
            return index
    index = TextIndex(view)
    _CACHE[:] = [(view, index)]
    return index


def search_all(idx: TextIndex, pats: Iterable[Pat], ctx: CheckContext) -> Iterator[Hit]:
    """Yield hits of every pattern over the indexed text (budget-checked)."""
    for pat in pats:
        for pos, value in pat.finditer(idx.text, ctx.budget):
            yield Hit(pat.id, value, pos, pos + len(value))


def hit_evidence(
    idx: TextIndex,
    hit: Hit,
    ctx: CheckContext,
    *,
    value: str | None = None,
    raises: bool = False,
    kind: EvidenceKind | None = None,
    form: EvidenceForm = EvidenceForm.PATTERN,
) -> Evidence:
    """Build pattern evidence for a hit (value defaults to the matched text)."""
    offset, loc, line, origin = idx.locate(hit.pos)
    return ev(
        form,
        hit.value if value is None else value,
        kind=kind or string_kind(ctx),
        offset=offset,
        loc=loc,
        line=line,
        path=origin,
        pattern_id=hit.pattern_id,
        raises=raises,
    )
