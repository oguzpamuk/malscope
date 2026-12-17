"""Correlation (CMB) runner - orchestrator side (ADR-12, 05_ARCHITECTURE 10 step A5).

CMB checks see only provisional findings (after suppression), never bytes.
Like artifact checks they produce exactly one result per artifact (K7);
chain-scope checks set ``root_only=True`` and are ``not_applicable`` elsewhere.
CMB checks do not see each other's findings (single pass).
"""

from __future__ import annotations

import time
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from typing import Any

from malscope.core.check import CheckOutcome, RegisteredCheck
from malscope.core.context import CorrelationContext, ProvisionalFinding, ScanSettings
from malscope.core.enums import CheckScope, CheckStatus, SkipReason
from malscope.core.models import Artifact, ArtifactNode, CheckResult
from malscope.core.registry import CORRELATION_PACKAGES, CheckRegistry, discover_checks
from malscope.pipeline.outcomes import (
    CheckRunner,
    exception_detail,
    outcome_to_result,
    simple_result,
)
from malscope.worker.protocol import DraftRecord

__all__ = ["CorrelationRun", "load_correlation_checks", "run_correlation"]


@dataclass(frozen=True, slots=True)
class CorrelationRun:
    """Results and drafts of all CMB checks."""

    results: tuple[CheckResult, ...]
    drafts: tuple[DraftRecord, ...]


def load_correlation_checks(
    packages: Iterable[str] = CORRELATION_PACKAGES,
    registry: CheckRegistry | None = None,
) -> tuple[RegisteredCheck, ...]:
    """Import the built-in correlation packages and return their CMB checks (ID order)."""
    reg = discover_checks(packages=tuple(packages), registry=registry)
    return reg.all(scope=CheckScope.CORRELATION)


def _bind(item: RegisteredCheck, ctx: CorrelationContext) -> Callable[[], CheckOutcome]:
    def call() -> CheckOutcome:
        return item.run_correlation(ctx)

    return call


def run_correlation(
    checks: Iterable[RegisteredCheck],
    *,
    artifacts: Mapping[str, Artifact],
    tree: tuple[ArtifactNode, ...],
    findings: tuple[ProvisionalFinding, ...],
    settings: ScanSettings,
    is_enabled: Callable[[Any], bool],
    timeout_s: float,
    runner: CheckRunner | None = None,
    clock: Callable[[], float] = time.monotonic,
) -> CorrelationRun:
    """Evaluate every CMB check on every artifact (deterministic order)."""
    run = runner or CheckRunner()
    results: list[CheckResult] = []
    drafts: list[DraftRecord] = []
    ordered = [artifacts[k] for k in sorted(artifacts)]
    for item in sorted(checks, key=lambda c: c.spec.id):
        spec = item.spec
        for art in ordered:
            if not spec.applies(art.real_type, is_root=art.is_root):
                results.append(simple_result(spec, art.id, CheckStatus.NOT_APPLICABLE))
                continue
            if not is_enabled(spec):
                results.append(
                    simple_result(
                        spec, art.id, CheckStatus.SKIPPED, SkipReason.DISABLED_BY_CONFIG, "config"
                    )
                )
                continue
            ctx = CorrelationContext(
                artifact=art,
                artifacts=artifacts,
                tree=tree,
                findings=findings,
                settings=settings,
                check_id=spec.id,
            )
            t0 = clock()
            call = run.call(_bind(item, ctx), float(spec.timeout_s or timeout_s))
            ms = int((clock() - t0) * 1000)
            if call.timed_out:
                results.append(
                    simple_result(
                        spec, art.id, CheckStatus.SKIPPED, SkipReason.TIMEOUT, "timeout", ms
                    )
                )
                continue
            if call.error is not None:
                results.append(
                    simple_result(
                        spec, art.id, CheckStatus.ERROR, None, exception_detail(call.error), ms
                    )
                )
                continue
            result, items = outcome_to_result(spec, art.id, call.value, ms)
            results.append(result)
            drafts.extend(DraftRecord(spec.id, art.id, d) for d in items)
    return CorrelationRun(tuple(results), tuple(drafts))
