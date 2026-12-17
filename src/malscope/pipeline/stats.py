"""Check counting rules (PRD FR-19, catalog section 4, ADR-02)."""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable, Mapping

from malscope.core.enums import CheckStatus, Severity, SkipReason
from malscope.core.filetypes import FileType
from malscope.core.models import ArtifactStats, CheckResult, Finding, FindingStats, ScanStats

__all__ = ["CountingInvariantError", "compute_finding_stats", "compute_scan_stats"]


class CountingInvariantError(AssertionError):
    """``passed + hit + n/a + skipped + error != registered x artifacts`` (AC-06)."""


def compute_scan_stats(
    results: Iterable[CheckResult],
    *,
    registered_checks: int,
    artifact_ids: Iterable[str],
    artifact_paths: Mapping[str, str],
    artifact_types: Mapping[str, FileType],
    missing_dependencies: Iterable[str] = (),
) -> ScanStats:
    """Aggregate per-pair results into :class:`ScanStats`.

    Raises:
        CountingInvariantError: If a pair is missing or duplicated. This is a
            pipeline bug and must fail loudly in tests (the CLI reports it as
            an internal error).
    """
    ids = tuple(artifact_ids)
    items = tuple(results)
    pairs = Counter((r.check_id, r.artifact_id) for r in items)
    if any(n != 1 for n in pairs.values()):
        raise CountingInvariantError("duplicate (check, artifact) result")
    status = Counter(r.status for r in items)
    skipped = Counter(r.skip_reason.value for r in items if r.skip_reason is not None)
    metrics: Counter[str] = Counter()
    per_art: dict[str, Counter[CheckStatus]] = {a: Counter() for a in ids}
    for r in items:
        metrics.update(r.metrics)
        per_art.setdefault(r.artifact_id, Counter())[r.status] += 1
    stats = ScanStats(
        registered_checks=registered_checks,
        artifacts=len(ids),
        passed=status[CheckStatus.PASSED],
        hit=status[CheckStatus.HIT],
        not_applicable=status[CheckStatus.NOT_APPLICABLE],
        skipped_total=status[CheckStatus.SKIPPED],
        error=status[CheckStatus.ERROR],
        skipped_by_reason={r.value: skipped[r.value] for r in SkipReason if skipped[r.value]},
        missing_dependencies=tuple(sorted(set(missing_dependencies))),
        by_artifact=tuple(
            ArtifactStats(
                artifact_id=a,
                path=artifact_paths.get(a, a),
                real_type=artifact_types.get(a, FileType.UNKNOWN),
                evaluated=c[CheckStatus.PASSED] + c[CheckStatus.HIT],
                hit=c[CheckStatus.HIT],
                skipped=c[CheckStatus.SKIPPED],
                error=c[CheckStatus.ERROR],
                not_applicable=c[CheckStatus.NOT_APPLICABLE],
            )
            for a, c in sorted(per_art.items())
        ),
        yara_rules_evaluated=metrics.get("yara_rules_evaluated", 0),
        patterns_evaluated=metrics.get("patterns_evaluated", 0),
    )
    if not stats.invariant_holds():
        raise CountingInvariantError(
            f"{len(items)} results != {registered_checks} checks x {len(ids)} artifacts"
        )
    return stats


def compute_finding_stats(findings: Iterable[Finding]) -> FindingStats:
    """Count findings; suppressed ones are reported but not counted (ADR-02)."""
    items = tuple(findings)
    counted = [f for f in items if f.counts]
    by_sev = Counter(f.severity.value for f in counted)
    return FindingStats(
        total=len(counted),
        suppressed=len(items) - len(counted),
        by_severity={s.value: by_sev.get(s.value, 0) for s in reversed(Severity)},
        risk_relevant=sum(1 for f in counted if f.severity is not Severity.INFO),
    )
