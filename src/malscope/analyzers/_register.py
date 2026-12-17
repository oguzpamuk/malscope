"""Registration helper shared by analyzer modules (self-registering at import)."""

from __future__ import annotations

from typing import Any

from malscope.analyzers.base import ANALYZERS, AnalyzerInput, AnalyzerSpec

__all__ = ["make_input", "register"]


def register(name: str, spec: AnalyzerSpec[Any]) -> AnalyzerSpec[Any]:
    """Add ``spec`` to :data:`ANALYZERS` once (idempotent across re-imports)."""
    if name not in ANALYZERS.names():
        ANALYZERS.add(name, spec)
    return spec


def make_input(*args: Any, **kwargs: Any) -> AnalyzerInput:
    """Thin alias of :class:`AnalyzerInput` for tests and helpers."""
    return AnalyzerInput(*args, **kwargs)
