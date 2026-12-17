"""Built-in analyzer catalog and convenience helpers (WP-2).

* :data:`ANALYZER_MODULES` - fixed module list imported by
  :func:`load_builtin_analyzers` (SEC-31: names are code constants).
* :data:`TYPE_DETECTOR` - ``(module, attr)`` of the type detector for
  ``core.registry.load_attribute``.
* :class:`LocalModelProvider` - memoising provider that runs analyzers
  directly (tests, byte-level check tests, WP-1 stub until the worker's
  ``LazyModelProvider`` exists).
* :func:`analyze_bytes` - one-shot: detect type, run one analyzer.
"""

from __future__ import annotations

from dataclasses import replace
from typing import Any, TypeVar

from malscope.analyzers.base import ANALYZERS, AnalyzerInput
from malscope.core.context import ByteView
from malscope.core.errors import BudgetExceeded, ModelUnavailable, ParseFailed
from malscope.core.filetypes import FileType
from malscope.core.modelkeys import ModelKey
from malscope.core.models import Artifact
from malscope.core.registry import load_attribute
from malscope.safety.limits import Budget, Limits

__all__ = [
    "ANALYZER_MODULES",
    "TYPE_DETECTOR",
    "LocalModelProvider",
    "analyze_bytes",
    "load_builtin_analyzers",
    "make_artifact_for",
]

T = TypeVar("T")

ANALYZER_MODULES: tuple[str, ...] = (
    "malscope.analyzers.text",
    "malscope.analyzers.script",
    "malscope.analyzers.pe",
    "malscope.analyzers.dotnet",
    "malscope.analyzers.elf",
    "malscope.analyzers.ole",
    "malscope.analyzers.ooxml",
    "malscope.analyzers.rtf",
    "malscope.analyzers.pdf",
    "malscope.analyzers.lnk",
    "malscope.analyzers.archive",
    "malscope.analyzers.html",
)
TYPE_DETECTOR: tuple[str, str] = ("malscope.analyzers.typedetect", "detect")


def load_builtin_analyzers() -> tuple[str, ...]:
    """Import every built-in analyzer module (idempotent); returns registered names."""
    for module in ANALYZER_MODULES:
        load_attribute(module, "__name__")
    return ANALYZERS.names()


def make_artifact_for(
    data: bytes, name: str = "sample.bin", type_hint: FileType | None = None
) -> Artifact:
    """Build an :class:`Artifact` whose ``type_info`` comes from real detection."""
    from malscope.analyzers.typedetect import detect
    from malscope.testing import make_artifact

    info = detect(ByteView(data), name, type_hint, Budget(Limits()))
    return replace(make_artifact(info.real_type, data, name=name), type_info=info)


class LocalModelProvider:
    """Runs analyzers in-process and memoises results or failures (FR-22)."""

    def __init__(
        self,
        artifact: Artifact,
        data: bytes,
        limits: Limits | None = None,
        budget: Budget | None = None,
    ) -> None:
        load_builtin_analyzers()
        self.limits = limits or Limits()
        self.budget = budget or Budget(self.limits)
        self.inp = AnalyzerInput(artifact, ByteView(data), self.limits, self.budget)
        self._memo: dict[str, Any] = {}

    def get(self, key: ModelKey[T]) -> T:
        """Return the model for ``key`` (raising ``ModelUnavailable`` subclasses)."""
        if key.name not in self._memo:
            spec = ANALYZERS.get(key.name)
            if self.inp.artifact.real_type not in spec.applies_to:
                self._memo[key.name] = ParseFailed(key.name, "not applicable")
            else:
                try:
                    self._memo[key.name] = spec.fn(self.inp)
                except (ModelUnavailable, BudgetExceeded) as exc:
                    self._memo[key.name] = exc
        value = self._memo[key.name]
        if isinstance(value, Exception):
            raise value
        if not isinstance(value, key.type):
            raise ParseFailed(key.name, "wrong model type")
        return value


def analyze_bytes(
    key: ModelKey[T],
    data: bytes,
    *,
    name: str = "sample.bin",
    type_hint: FileType | None = None,
    limits: Limits | None = None,
) -> T:
    """Detect the type of ``data`` and run the analyzer for ``key``."""
    return LocalModelProvider(make_artifact_for(data, name, type_hint), data, limits).get(key)
