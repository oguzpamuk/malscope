"""PE helpers for optional text-view lookups (strings next to imports)."""

from __future__ import annotations

from collections.abc import Iterable

from malscope.checks.gen._regex import Pat
from malscope.checks.gen._text import Hit, TextIndex, hit_evidence, search_all, text_index
from malscope.core.context import CheckContext
from malscope.core.modelkeys import TEXT
from malscope.core.models import Evidence

__all__ = ["string_hits", "strings_index"]


def strings_index(ctx: CheckContext) -> TextIndex | None:
    """Text index of the artifact, or ``None`` if the text view is unavailable."""
    view = ctx.try_model(TEXT)
    return text_index(view) if view is not None else None


def string_hits(
    ctx: CheckContext, pats: Iterable[Pat], idx: TextIndex | None = None
) -> tuple[list[Hit], list[Evidence]]:
    """Hits and evidence for ``pats`` in the text view (empty if unavailable)."""
    index = idx or strings_index(ctx)
    if index is None:
        return [], []
    hits = list(search_all(index, pats, ctx))
    return hits, [hit_evidence(index, h, ctx) for h in hits]
