"""User-facing check-count summary (FR-19, AC-07, 05_ARCHITECTURE 11.3).

The headline number is *only* ``passed + hit`` ("evaluated checks").
``not_applicable``, ``skipped`` and ``error`` are shown separately, never added
to the headline. Findings exclude suppressed ones (ADR-02). Reporters (WP-5)
should use :func:`summarize` so the console, JSON and Markdown agree.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from malscope.core.enums import Severity
from malscope.core.models import Report

__all__ = ["CheckCountSummary", "headline_text", "short_text", "summarize"]


@dataclass(frozen=True, slots=True)
class CheckCountSummary:
    """Numbers behind "N checks run, M findings"."""

    registered_checks: int
    artifacts: int
    evaluated: int
    passed: int
    hit: int
    not_applicable: int
    skipped: int
    error: int
    coverage_ratio: float
    findings: int
    suppressed: int
    skipped_by_reason: dict[str, int] = field(default_factory=dict)
    missing_dependencies: tuple[str, ...] = ()
    by_severity: dict[str, int] = field(default_factory=dict)


def summarize(report: Report) -> CheckCountSummary:
    """Project a report onto the check/finding counters (single source: ``ScanStats``)."""
    s = report.check_stats
    f = report.finding_stats
    return CheckCountSummary(
        registered_checks=s.registered_checks,
        artifacts=s.artifacts,
        evaluated=s.evaluated,
        passed=s.passed,
        hit=s.hit,
        not_applicable=s.not_applicable,
        skipped=s.skipped_total,
        error=s.error,
        coverage_ratio=s.coverage_ratio,
        findings=f.total,
        suppressed=f.suppressed,
        skipped_by_reason=dict(s.skipped_by_reason),
        missing_dependencies=s.missing_dependencies,
        by_severity={k: v for k, v in f.by_severity.items() if v},
    )


def short_text(summary: CheckCountSummary) -> str:
    """``"N checks run, M findings."``."""
    return f"{summary.evaluated} checks run, {summary.findings} findings."


def headline_text(summary: CheckCountSummary) -> str:
    """Three-line console headline (05_ARCHITECTURE 11.3)."""
    reasons = ", ".join(f"{k} {v}" for k, v in sorted(summary.skipped_by_reason.items()))
    if summary.missing_dependencies:
        reasons += ": " + ", ".join(summary.missing_dependencies)
    skipped = f"skipped {summary.skipped}" + (f" ({reasons})" if reasons else "")
    severities = ", ".join(
        f"{summary.by_severity[s.value]} {s.value}"
        for s in reversed(Severity)
        if summary.by_severity.get(s.value)
    )
    findings = f"{summary.findings} findings"
    if summary.suppressed:
        findings += f" (excluding {summary.suppressed} suppressed)"
    return "\n".join(
        (
            f"{summary.evaluated} checks evaluated on {summary.artifacts} artifacts "
            f"(passed {summary.passed} · hit {summary.hit}).",
            f"not_applicable {summary.not_applicable} · {skipped} · error {summary.error} · "
            f"coverage {summary.coverage_ratio * 100:.1f}%",
            findings + (f": {severities}." if severities else "."),
        )
    )
