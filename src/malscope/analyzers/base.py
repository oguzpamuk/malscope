"""Analyzer (parser) plugin interface - implemented by WP-2.

An analyzer turns an artifact's bytes into one parsed model exactly once per
artifact (FR-22). It runs inside the worker only.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Generic, Protocol, TypeVar

from malscope.core.context import ByteView
from malscope.core.filetypes import FileType
from malscope.core.modelkeys import ModelKey
from malscope.core.models import Artifact, TypeInfo
from malscope.core.registry import NamedRegistry
from malscope.safety.limits import Budget, Limits

__all__ = ["ANALYZERS", "AnalyzerInput", "AnalyzerSpec", "ModelAnalyzer", "TypeDetector"]

T_co = TypeVar("T_co", covariant=True)
T = TypeVar("T")


@dataclass(frozen=True, slots=True)
class AnalyzerInput:
    """Everything an analyzer may read."""

    artifact: Artifact
    data: ByteView
    limits: Limits
    budget: Budget


class ModelAnalyzer(Protocol[T_co]):
    """Callable producing a parsed model.

    Contract:
        * Raise :class:`~malscope.core.errors.ParseFailed` on malformed input.
        * Raise :class:`~malscope.core.errors.DependencyMissing` if a needed
          optional package is absent and no stdlib fallback exists.
        * Raise :class:`~malscope.core.errors.BudgetExceeded` on limits.
        * Never write to disk, never open sockets, never execute content.
    """

    def __call__(self, inp: AnalyzerInput) -> T_co:
        """Parse and return the model."""
        ...


@dataclass(frozen=True, slots=True)
class AnalyzerSpec(Generic[T]):
    """Registration record of an analyzer."""

    key: ModelKey[T]
    applies_to: frozenset[FileType]
    fn: ModelAnalyzer[T]
    requires: tuple[str, ...] = ()
    version: str = "1.0.0"


ANALYZERS: NamedRegistry[AnalyzerSpec[object]] = NamedRegistry("analyzer")


class TypeDetector(Protocol):
    """Content-based type detection (FR-06..FR-10), implemented by WP-2.

    Args:
        data: Artifact bytes (bounded view).
        display_name: Sanitised name, used ONLY to fill ``claimed_extension``
            and as a tie-breaker for script language (catalog 6.2), never to
            decide the real type of binary formats (FR-02).
        type_hint: Virtual type forced by an extractor (``cmdline`` ...).
        budget: Per-root budget.
    """

    def __call__(
        self,
        data: ByteView,
        display_name: str,
        type_hint: FileType | None,
        budget: Budget,
    ) -> TypeInfo:
        """Return the detected type information."""
        ...
