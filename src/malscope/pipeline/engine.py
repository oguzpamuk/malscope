"""Artifact check engine: the status decision table (05_ARCHITECTURE 7.5, FR-18..FR-20).

For every artifact, every registered artifact-scope check (ID order) yields
exactly one :class:`CheckResult` (I-5). Rows, evaluated in this order:

==  =============================================================  ===============================
 2  ``not spec.applies(real_type, is_root)``                         ``not_applicable``
 3  disabled by ``--enable/--disable``                               ``skipped:disabled_by_config``
 4a a ``requires_settings`` setting is empty (no YARA rules)          ``not_applicable``
 4  a ``requires`` package is missing                                ``skipped:missing_dependency``
 1  artifact poisoned by a watchdog kill / worker dirty              ``skipped:timeout``
 5  root budget exhausted (deadline / unpacked bytes)        ``skipped:timeout|limit_reached``
 6  ``spec.models`` resolution failed                                ``skipped:<reason>`` (or n/a)
 7  ``run`` exceeded the per-check timeout (thread)                  ``skipped:timeout`` (+ dirty)
 8  ``SkipCheck`` raised                                             ``skipped:<reason>``
 9  ``BudgetExceeded`` raised                                ``skipped:limit_reached|timeout``
10  any other exception                                              ``error`` (``Exc: msg``)
11  returned ``CheckOutcome``                                        its status (validated)
==  =============================================================  ===============================

Note: the static rows 2-4 are evaluated before row 1 so that a poisoned PDF
does not report PE checks as ``skipped:timeout``; this matches how Aggregate
synthesises results for unfinished artifacts (05_ARCHITECTURE 10, A2).
"""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from typing import Any, Final

from malscope.core.check import RegisteredCheck
from malscope.core.context import (
    ArtifactFeatures,
    ByteView,
    CheckContext,
    ModelProvider,
    PatternSource,
    ScanSettings,
)
from malscope.core.enums import CheckScope, CheckStatus, LimitName, SkipReason
from malscope.core.errors import BudgetExceeded, ModelUnavailable, SkipCheck
from malscope.core.modelkeys import ModelKey
from malscope.core.models import Artifact, ArtifactNode, CheckResult, ChildSummary, LimitEvent
from malscope.core.registry import CheckRegistry
from malscope.pipeline.models_provider import ModelNotApplicable, budget_cause, deps_available
from malscope.pipeline.outcomes import (
    CheckRunner,
    exception_detail,
    limit_event_for,
    outcome_to_result,
    simple_result,
)
from malscope.safety.limits import Budget, Limits
from malscope.worker.protocol import DraftRecord

__all__ = ["ArtifactRun", "CheckEngine", "EngineConfig"]

_TIME_LIMITS: Final = frozenset({LimitName.ROOT_TIMEOUT, LimitName.CHECK_TIMEOUT})


@dataclass(frozen=True, slots=True)
class EngineConfig:
    """Static inputs of the engine.

    Attributes:
        limits: Effective limits (``check_timeout_s``).
        settings: Check-visible settings.
        patterns: Pattern registry handed to checks as ``ctx.patterns``.
        is_enabled: ``--enable/--disable`` predicate.
        available: Optional-package probe.
    """

    limits: Limits
    settings: ScanSettings
    patterns: PatternSource
    is_enabled: Callable[[Any], bool] = lambda _spec: True
    available: Callable[[str], bool] = deps_available


@dataclass(frozen=True, slots=True)
class ArtifactRun:
    """Everything the engine produced for one artifact."""

    results: tuple[CheckResult, ...]
    drafts: tuple[DraftRecord, ...]
    limit_events: tuple[LimitEvent, ...] = ()
    dirty: bool = False


@dataclass(slots=True)
class _State:
    results: list[CheckResult] = field(default_factory=list)
    drafts: list[DraftRecord] = field(default_factory=list)
    limits: list[LimitEvent] = field(default_factory=list)
    dirty: bool = False


def _model_skip(exc: ModelUnavailable) -> tuple[SkipReason, str]:
    cause = budget_cause(exc)
    if cause is not None:
        reason = SkipReason.TIMEOUT if cause.limit in _TIME_LIMITS else SkipReason.LIMIT_REACHED
        return reason, f"{exc.model_name}: {cause.limit.value}"
    detail = exc.detail or exc.model_name
    package = getattr(exc, "package", None)
    if exc.skip_reason is SkipReason.MISSING_DEPENDENCY and isinstance(package, str):
        detail = package
    return exc.skip_reason, detail


class CheckEngine:
    """Runs artifact-scope checks sequentially (NFR-09) with per-check timeouts.

    Args:
        registry: Check registry (``DEFAULT_REGISTRY`` in the worker).
        config: Engine configuration.
        budget: Per-root budget.
        runner: Thread runner (injectable for tests).
        clock: Monotonic clock for durations.
    """

    def __init__(
        self,
        registry: CheckRegistry,
        config: EngineConfig,
        budget: Budget,
        *,
        runner: CheckRunner | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.registry = registry
        self.config = config
        self.budget = budget
        self.runner = runner or CheckRunner()
        self._clock = clock
        self._checks = registry.all(scope=CheckScope.ARTIFACT)

    @property
    def checks(self) -> tuple[RegisteredCheck, ...]:
        """Registered artifact checks, sorted by id."""
        return self._checks

    def required_models(self, artifact: Artifact) -> tuple[ModelKey[Any], ...]:
        """Models declared by checks that will actually run on ``artifact``."""
        keys: dict[str, ModelKey[Any]] = {}
        for item in self._checks:
            if self._static_status(item, artifact) is None:
                for key in item.spec.models:
                    keys.setdefault(key.name, key)
        return tuple(keys[name] for name in sorted(keys))

    def _static_status(self, item: RegisteredCheck, artifact: Artifact) -> CheckResult | None:
        spec = item.spec
        if not spec.applies(artifact.real_type, is_root=artifact.is_root):
            return simple_result(spec, artifact.id, CheckStatus.NOT_APPLICABLE)
        if not self.config.is_enabled(spec):
            return simple_result(
                spec, artifact.id, CheckStatus.SKIPPED, SkipReason.DISABLED_BY_CONFIG, "config"
            )
        unset = [n for n in spec.requires_settings if not getattr(self.config.settings, n, None)]
        if unset:
            # Nothing to evaluate (e.g. no YARA rules): not a coverage loss (ANL-16).
            return simple_result(
                spec, artifact.id, CheckStatus.NOT_APPLICABLE, None, f"not configured: {unset[0]}"
            )
        missing = [p for p in spec.requires if not self.config.available(p)]
        if missing:
            return simple_result(
                spec, artifact.id, CheckStatus.SKIPPED, SkipReason.MISSING_DEPENDENCY, missing[0]
            )
        return None

    def _budget_status(self, item: RegisteredCheck, artifact: Artifact) -> CheckResult | None:
        if self.budget.remaining_s <= 0:
            return simple_result(
                item.spec, artifact.id, CheckStatus.SKIPPED, SkipReason.TIMEOUT, "root deadline"
            )
        if self.budget.unpacked_bytes > self.config.limits.max_total_unpacked_bytes:
            return simple_result(
                item.spec,
                artifact.id,
                CheckStatus.SKIPPED,
                SkipReason.LIMIT_REACHED,
                LimitName.TOTAL_UNPACKED_BYTES.value,
            )
        return None

    def run_artifact(
        self,
        *,
        artifact: Artifact,
        node: ArtifactNode,
        data: ByteView,
        features: ArtifactFeatures,
        children: tuple[ChildSummary, ...],
        models: ModelProvider,
        poisoned: bool = False,
        deadline: float | None = None,
    ) -> ArtifactRun:
        """Evaluate every registered artifact check on one artifact.

        ``deadline`` (engine clock) is the artifact's check-time budget: checks
        not yet started when it passes are ``skipped:timeout`` ("artifact time
        budget") and one ``artifact_timeout`` limit event is recorded, so the
        results gathered so far reach the parent before the per-artifact
        watchdog would kill the worker and lose them (SECBUG-02).
        """
        base = CheckContext(
            artifact=artifact,
            node=node,
            data=data,
            features=features,
            children=children,
            settings=self.config.settings,
            limits=self.config.limits,
            budget=self.budget,
            patterns=self.config.patterns,
            _models=models,
        )
        state = _State()
        cut = 0
        for item in self._checks:
            result: CheckResult | None = None
            if deadline is not None and not (poisoned or state.dirty) and self._clock() >= deadline:
                result = self._static_status(item, artifact) or simple_result(
                    item.spec,
                    artifact.id,
                    CheckStatus.SKIPPED,
                    SkipReason.TIMEOUT,
                    "artifact time budget",
                )
                cut += result.skip_reason is SkipReason.TIMEOUT
            state.results.append(result or self._one(item, base, state, poisoned))
        if cut:
            state.limits.append(
                limit_event_for(
                    LimitName.ARTIFACT_TIMEOUT,
                    self.config.limits,
                    artifact.id,
                    f"{cut} checks not started (artifact time budget)",
                )
            )
        return ArtifactRun(
            results=tuple(state.results),
            drafts=tuple(state.drafts),
            limit_events=tuple(state.limits),
            dirty=state.dirty,
        )

    def _one(
        self, item: RegisteredCheck, base: CheckContext, state: _State, poisoned: bool
    ) -> CheckResult:
        artifact = base.artifact
        static = self._static_status(item, artifact)
        if static is not None:
            return static
        if poisoned or state.dirty:
            detail = "artifact watchdog" if poisoned else "worker dirty"
            return simple_result(
                item.spec, artifact.id, CheckStatus.SKIPPED, SkipReason.TIMEOUT, detail
            )
        budget_result = self._budget_status(item, artifact)
        if budget_result is not None:
            return budget_result
        model_result = self._resolve_models(item, base)
        if model_result is not None:
            return model_result
        return self._execute(item, replace(base, check_id=item.spec.id), state)

    def _resolve_models(self, item: RegisteredCheck, ctx: CheckContext) -> CheckResult | None:
        spec = item.spec
        for key in spec.models:
            try:
                ctx.model(key)
            except ModelNotApplicable as exc:
                return simple_result(
                    spec, ctx.artifact.id, CheckStatus.NOT_APPLICABLE, detail=exc.detail
                )
            except ModelUnavailable as exc:
                reason, detail = _model_skip(exc)
                return simple_result(spec, ctx.artifact.id, CheckStatus.SKIPPED, reason, detail)
        return None

    def _execute(self, item: RegisteredCheck, ctx: CheckContext, state: _State) -> CheckResult:
        spec = item.spec
        aid = ctx.artifact.id
        timeout = float(spec.timeout_s or self.config.limits.check_timeout_s)
        t0 = self._clock()
        call = self.runner.call(lambda: item.run_artifact(ctx), timeout)
        ms = int((self._clock() - t0) * 1000)
        if call.timed_out:
            state.dirty = state.dirty or call.thread_alive
            state.limits.append(
                limit_event_for(LimitName.CHECK_TIMEOUT, self.config.limits, aid, spec.id)
            )
            return simple_result(
                spec, aid, CheckStatus.SKIPPED, SkipReason.TIMEOUT, f"timeout {timeout:g}s", ms
            )
        error = call.error
        if error is not None:
            return self._from_exception(
                spec_id=spec.id, item=item, aid=aid, exc=error, ms=ms, state=state
            )
        result, drafts = outcome_to_result(spec, aid, call.value, ms)
        state.drafts.extend(DraftRecord(spec.id, aid, d) for d in drafts)
        return result

    def _from_exception(
        self,
        *,
        spec_id: str,
        item: RegisteredCheck,
        aid: str,
        exc: BaseException,
        ms: int,
        state: _State,
    ) -> CheckResult:
        spec = item.spec
        if isinstance(exc, SkipCheck):
            return simple_result(spec, aid, CheckStatus.SKIPPED, exc.reason, exc.detail or None, ms)
        if isinstance(exc, BudgetExceeded):
            state.limits.append(limit_event_for(exc.limit, self.config.limits, aid, spec_id))
            reason = SkipReason.TIMEOUT if exc.limit in _TIME_LIMITS else SkipReason.LIMIT_REACHED
            return simple_result(spec, aid, CheckStatus.SKIPPED, reason, exc.limit.value, ms)
        if isinstance(exc, ModelUnavailable):
            reason, detail = _model_skip(exc)
            return simple_result(spec, aid, CheckStatus.SKIPPED, reason, detail, ms)
        return simple_result(spec, aid, CheckStatus.ERROR, None, exception_detail(exc), ms)
