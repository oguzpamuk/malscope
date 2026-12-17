"""Lazy, memoising model provider (FR-22, 05_ARCHITECTURE 8.1).

Each ``(artifact, model)`` pair is parsed at most once; success *and* failure
are memoised. Analyzer failures are mapped to the ``ModelUnavailable`` family:

* no analyzer registered / required package missing -> ``DependencyMissing``
* analyzer not applicable to the artifact type -> :class:`ModelNotApplicable`
  (the engine reports ``not_applicable``)
* ``BudgetExceeded`` -> memoised and recorded as a :class:`LimitEvent`
* any other exception (incl. ``RecursionError``/``MemoryError``) -> ``ParseFailed``;
  the short message is recorded in :attr:`parse_errors` (feeds GEN-012).

This module never imports ``malscope.analyzers`` (RV-01): the worker passes
:class:`AnalyzerBinding` adapters built from the WP-2 ``ANALYZERS`` registry.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from typing import Final, TypeVar, cast

from malscope.core.context import ByteView
from malscope.core.deps import is_available
from malscope.core.enums import LimitName
from malscope.core.errors import (
    BudgetExceeded,
    DependencyMissing,
    ModelUnavailable,
    ParseFailed,
)
from malscope.core.filetypes import FileType
from malscope.core.modelkeys import ModelKey
from malscope.core.models import Artifact, LimitEvent
from malscope.pipeline.outcomes import exception_detail, limit_event_for
from malscope.safety.limits import Budget, Limits

__all__ = ["AnalyzerBinding", "LazyModelProvider", "ModelNotApplicable", "deps_available"]

T = TypeVar("T")

#: Structural defects that make part of a container unreachable (SECBUG-10).
_LOOP_DEFECTS: Final = (
    "fat_loop",
    "mini_loop",
    "fat_out_of_range",
    "mini_out_of_range",
    "directory_cycle",
    "dir_loop",
    "xref_prev_loop",
)


class ModelNotApplicable(ModelUnavailable):
    """The model's analyzer does not apply to the artifact's real type."""


@dataclass(frozen=True, slots=True)
class AnalyzerBinding:
    """Pipeline-side view of a registered analyzer (``analyzers.base.AnalyzerSpec``).

    Attributes:
        name: Model key name (``pe``, ``text`` ...).
        applies_to: Real types the analyzer handles.
        requires: Optional packages (``deps.OPTIONAL_PACKAGES`` keys).
        parse: ``(artifact, data, limits, budget) -> model``.
    """

    name: str
    applies_to: frozenset[FileType]
    requires: tuple[str, ...]
    parse: Callable[[Artifact, ByteView, Limits, Budget], object]


def deps_available(name: str) -> bool:
    """``deps.is_available`` that treats unknown package names as missing."""
    try:
        return is_available(name)
    except KeyError:
        return False


class LazyModelProvider:
    """Implements :class:`~malscope.core.context.ModelProvider` for one artifact."""

    def __init__(
        self,
        artifact: Artifact,
        data: ByteView,
        analyzers: Mapping[str, AnalyzerBinding],
        limits: Limits,
        budget: Budget,
        *,
        available: Callable[[str], bool] = deps_available,
    ) -> None:
        self.artifact = artifact
        self.data = data
        self._analyzers = analyzers
        self._limits = limits
        self._budget = budget
        self._available = available
        self._memo: dict[str, object] = {}
        self._errors: dict[str, ModelUnavailable] = {}
        self.parse_errors: dict[str, str] = {}
        self.limit_events: list[LimitEvent] = []

    def is_applicable(self, key: ModelKey[object]) -> bool:
        """True unless an analyzer exists and does not handle this artifact type."""
        binding = self._analyzers.get(key.name)
        return binding is None or self.artifact.real_type in binding.applies_to

    def get(self, key: ModelKey[T]) -> T:
        """Return the model, parsing it on first use.

        Raises:
            ModelUnavailable: Memoised failure (subclass tells the skip reason).
        """
        if key.name in self._memo:
            return cast(T, self._memo[key.name])
        if key.name in self._errors:
            raise self._errors[key.name]
        try:
            value = self._parse(key)
        except ModelUnavailable as exc:
            self._errors[key.name] = exc
            raise
        self._memo[key.name] = value
        return value

    def preload(self, keys: Iterable[ModelKey[object]]) -> None:
        """Resolve ``keys`` eagerly (analyze phase) so ``parse_errors`` is complete."""
        for key in keys:
            try:
                self.get(key)
            except ModelUnavailable:
                continue

    def _parse(self, key: ModelKey[T]) -> T:
        binding = self._analyzers.get(key.name)
        if binding is None:
            raise DependencyMissing(key.name, f"analyzer:{key.name}")
        if self.artifact.real_type not in binding.applies_to:
            raise ModelNotApplicable(key.name, f"not applicable to {self.artifact.real_type}")
        for package in binding.requires:
            if not self._available(package):
                raise DependencyMissing(key.name, package)
        try:
            value = binding.parse(self.artifact, self.data, self._limits, self._budget)
        except ModelUnavailable as exc:
            if isinstance(exc, ParseFailed):
                self.parse_errors[key.name] = exc.detail or "parse failed"
            raise
        except BudgetExceeded as exc:
            self.limit_events.append(
                limit_event_for(
                    exc.limit, self._limits, self.artifact.id, f"{key.name}: {exc.detail}"
                )
            )
            raise _BudgetModelError(key.name, exc) from exc
        except Exception as exc:
            detail = exception_detail(exc)
            self.parse_errors[key.name] = detail
            raise ParseFailed(key.name, detail) from exc
        if not isinstance(value, key.type):
            detail = f"analyzer returned {type(value).__name__}"
            self.parse_errors[key.name] = detail
            raise ParseFailed(key.name, detail)
        self._structural_defects(key.name, value)
        return value

    def _structural_defects(self, name: str, model: object) -> None:
        """Surface structure loops and cut-off nesting (ST-14, SEC-17, SECBUG-10).

        A FAT/mini-FAT loop, a directory cycle, an ISO directory loop or a PDF
        ``/Prev`` loop means part of the structure was deliberately made
        unreachable for parsers. The model keeps the defect; here it becomes a
        parse error (GEN-012 evidence) and a ``parse_depth`` limit event, so the
        report is ``analysis_incomplete`` and never silently ``likely_benign``.
        Nesting deeper than ``max_parse_depth`` (RTF groups) is the same limit.
        """
        found: list[str] = []
        for attr in ("defects", "anomalies"):
            values = getattr(model, attr, ())
            if isinstance(values, (tuple, list)):
                found += [v for v in values if isinstance(v, str) and v.startswith(_LOOP_DEFECTS)]
        loops = list(dict.fromkeys(found))
        if loops:
            text = ", ".join(loops[:8])
            self.parse_errors[f"{name}:structure"] = f"structural loop: {text}"
            self.limit_events.append(
                limit_event_for(
                    LimitName.PARSE_DEPTH, self._limits, self.artifact.id, f"{name}: {text}"
                )
            )
        depth = getattr(model, "max_group_depth", None)
        if isinstance(depth, int) and depth > self._limits.max_parse_depth:
            self.limit_events.append(
                limit_event_for(
                    LimitName.PARSE_DEPTH,
                    self._limits,
                    self.artifact.id,
                    f"{name}: nesting depth {depth} > {self._limits.max_parse_depth}",
                )
            )


class _BudgetModelError(ModelUnavailable):
    """A model could not be produced because a budget limit was hit."""

    def __init__(self, model_name: str, cause: BudgetExceeded) -> None:
        super().__init__(model_name, cause.detail)
        self.cause = cause


def budget_cause(exc: ModelUnavailable) -> BudgetExceeded | None:
    """Return the underlying ``BudgetExceeded`` of a model failure, if any."""
    return exc.cause if isinstance(exc, _BudgetModelError) else None
