"""Orchestrator: ``scan(path, config) -> Report`` (05_ARCHITECTURE 4.1, 12, 15.2).

Per root: supervisor (sandboxed worker, watchdog, resume) -> aggregate (+ CMB)
-> scoring (WP-5 :class:`~malscope.scoring.api.Scorer`) -> :class:`Report`.

The orchestrator never reads sample content (I-1) and never imports
analyzers, extractors or checks (RV-01). Before the first worker is spawned
the AI key variables are removed from ``os.environ`` (SEC-72), after the
scorer has been created (it captures the key).

Scorer resolution: an explicit ``scorer`` argument wins; otherwise the
factory registered as ``SCORERS["default"]`` (WP-5) after importing
``SCORER_MODULES``; otherwise ``scoring.service.ScoringService(config)`` if
present; otherwise :class:`UnavailableScorer` (verdict ``inconclusive`` +
warning, never a silent "benign").
"""

from __future__ import annotations

import logging
import os
import platform
import uuid
from collections.abc import Iterable, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from typing import Final

from malscope import CATALOG_VERSION, __version__
from malscope.config.loader import config_sha256
from malscope.config.schema import AI_KEY_ENV, ANTHROPIC_KEY_ENV, MalscopeConfig
from malscope.core.check import CheckMeta, RegisteredCheck
from malscope.core.enums import (
    AIStatus,
    CheckScope,
    FinalScoreSource,
    RiskLevel,
    ScoreConfidence,
    Severity,
    Verdict,
)
from malscope.core.errors import MalscopeError
from malscope.core.models import (
    REPORT_SCHEMA_VERSION,
    AIScoreResult,
    Report,
    ScoreResult,
    ScoringResult,
    TargetInfo,
    ToolInfo,
)
from malscope.core.registry import DEFAULT_REGISTRY, discover_modules, load_attribute
from malscope.logs import log_context
from malscope.pipeline.aggregate import AggregateInput, aggregate
from malscope.pipeline.intake import SkippedTarget, Target, collect_targets, describe_target
from malscope.pipeline.jobconfig import (
    JobConfig,
    PluginSet,
    encode_job_config,
    make_enabled_predicate,
    params_to_json,
)
from malscope.safety.proc import harden_orchestrator, scrub_orchestrator_env
from malscope.safety.runtime import (
    TEMP_DIRS,
    python_runtime_warning,
    safe_temp_root,
)
from malscope.safety.text import for_log
from malscope.scoring.api import DEFAULT_SCORER, SCORER_MODULES, SCORERS, Scorer, ScoringInput
from malscope.worker.protocol import PROTOCOL_VERSION, WorkerJob
from malscope.worker.supervisor import RootRun, Supervisor, SupervisorSettings

__all__ = [
    "BatchResult",
    "ScanError",
    "ScanOptions",
    "TargetFailure",
    "UnavailableScorer",
    "build_job_config",
    "load_correlation",
    "resolve_scorer",
    "scan",
    "scan_many",
    "scrub_secret_env",
]

_log = logging.getLogger("malscope.orchestrator")
#: Environment variables holding secrets, removed before worker spawn (SEC-72).
SECRET_ENV: Final = (AI_KEY_ENV, ANTHROPIC_KEY_ENV, "MALSCOPE_REDACTION_KEY")


class ScanError(MalscopeError):
    """A target could not be analysed at all (CLI exit code 3)."""


@dataclass(frozen=True, slots=True)
class ScanOptions:
    """Run-time options that are not part of the TOML config.

    Attributes:
        plugins: Plugin packages (production defaults; tests pass stubs).
        correlation_checks: Explicit CMB checks (default: discovered from
            ``plugins.correlation_packages``).
        reference_time_utc: Fixed reference time (FR-21); default: run start.
        scrub_secret_env: Remove AI key variables from ``os.environ`` (SEC-72).
        log_level: Worker log level forwarded as ``LOG`` events.
        kill_grace_s: SIGTERM -> SIGKILL grace.
        follow_symlinks: Follow symlinks during directory intake (FR-05).
    """

    plugins: PluginSet = field(default_factory=PluginSet)
    correlation_checks: tuple[RegisteredCheck, ...] | None = None
    reference_time_utc: str | None = None
    scrub_secret_env: bool = True
    log_level: int = logging.WARNING
    kill_grace_s: float = 2.0
    follow_symlinks: bool = False


@dataclass(frozen=True, slots=True)
class TargetFailure:
    """A target that produced no report."""

    target: Target
    reason: str


@dataclass(frozen=True, slots=True)
class BatchResult:
    """Output of :func:`scan_many` (input order preserved).

    Attributes:
        reports: One report per distinct root (SHA256-unique).
        failures: Targets that produced no report.
        skipped: Paths not scanned (FR-05); ``explicit`` ones were given by the user.
        files_truncated: ``max_files_per_scan`` stopped the listing (FR-01).
        duplicates: Paths not reported again because the same file or the same
            content (SHA256) was already scanned (BUG-17).
    """

    reports: tuple[Report, ...]
    failures: tuple[TargetFailure, ...]
    skipped: tuple[SkippedTarget, ...]
    files_truncated: bool = False
    duplicates: tuple[SkippedTarget, ...] = ()


# --------------------------------------------------------------------------- #
# Scoring
# --------------------------------------------------------------------------- #


class UnavailableScorer:
    """Placeholder used only when no WP-5 scorer is installed.

    Applies the ADR-06 critical floor, otherwise score 0; the verdict is
    always ``inconclusive`` (fail-closed) and ``scoring_unavailable`` is warned.
    """

    def score(self, inp: ScoringInput) -> ScoringResult:
        """Return a minimal, explicit "no scorer" result."""
        critical = tuple(f.id for f in inp.findings if f.counts and f.severity is Severity.CRITICAL)
        score = 70 if critical else 0
        det = ScoreResult(
            version="unavailable",
            score=score,
            raw_total=0,
            floor=score,
            floor_reason=critical,
            risk_level=RiskLevel.from_score(score),
            verdict=Verdict.INCONCLUSIVE,
            confidence=ScoreConfidence.LOW,
            categories=(),
            contributions=(),
        )
        ai = AIScoreResult(
            status=AIStatus.DISABLED,
            provider="none",
            model="none",
            prompt_version="none",
            reason="scorer_unavailable",
        )
        return ScoringResult(
            final_score=score,
            final_score_source=FinalScoreSource.DETERMINISTIC_FALLBACK,
            clamped=False,
            risk_level=RiskLevel.from_score(score),
            verdict=Verdict.INCONCLUSIVE,
            confidence=ScoreConfidence.LOW,
            deterministic=det,
            ai=ai,
            floor=score,
            floor_reason=critical,
            warnings=("scoring_unavailable",),
        )


def resolve_scorer(config: MalscopeConfig) -> Scorer:
    """Return WP-5's scorer (``SCORERS`` registry, then ``ScoringService``), else a placeholder."""
    service: object = None
    for module in SCORER_MODULES:
        try:
            candidate = load_attribute(module, "ScoringService", optional=True)
        except Exception as exc:
            _log.warning("scorer import failed: %s", for_log(exc))
            continue
        service = service or candidate
    if DEFAULT_SCORER in SCORERS.names():
        return SCORERS.get(DEFAULT_SCORER)(config)
    if callable(service):
        scorer = service(config)
        if callable(getattr(scorer, "score", None)):
            return scorer  # type: ignore[no-any-return]
    _log.warning("no scorer installed; using placeholder")
    return UnavailableScorer()


def scrub_secret_env() -> tuple[str, ...]:
    """Remove secret variables from the orchestrator (SEC-72/73, SECBUG-04).

    After the scorer captured the API key: proxy settings are snapshotted for
    the AI transport, every secret/proxy variable is deleted from
    ``os.environ``, their values are wiped from the initial environment block
    (``/proc/<pid>/environ``), core dumps are disabled and the process is made
    non-dumpable. Returns the removed names (never values).
    """
    removed = scrub_orchestrator_env()
    harden_orchestrator()
    return removed


# --------------------------------------------------------------------------- #
# Jobs
# --------------------------------------------------------------------------- #


def _utc_now() -> str:
    return datetime.now(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def build_job_config(
    config: MalscopeConfig, plugins: PluginSet, *, reference_time_utc: str, log_level: int
) -> JobConfig:
    """Project the effective config onto the check-visible worker job config (no secrets)."""
    return JobConfig(
        limits=config.limits,
        enable=config.enable,
        disable=config.disable,
        params_json=params_to_json(config.check_params),
        severity_overrides=dict(config.severity_overrides),
        targeting_keywords=config.targeting_keywords,
        ioc_allowlist=config.ioc_allowlist,
        installer_allowlist=config.installer_allowlist,
        archive_passwords=config.archive_passwords,
        yara_rule_dirs=config.yara_rule_dirs,
        reference_time_utc=reference_time_utc,
        check_packages=plugins.check_packages,
        analyzer_packages=plugins.analyzer_packages,
        extractor_packages=plugins.extractor_packages,
        type_detector=plugins.type_detector,
        log_level=log_level,
    )


def load_correlation(plugins: PluginSet) -> tuple[tuple[RegisteredCheck, ...], tuple[str, ...]]:
    """Import CMB packages (orchestrator side) and return their checks plus problems."""
    problems: list[str] = []

    def on_error(module: str, exc: Exception) -> None:
        problems.append(f"plugin_import_failed: {module}: {type(exc).__name__}")

    discover_modules(plugins.correlation_packages, optional=True, on_error=on_error)
    prefixes = tuple(p + "." for p in plugins.correlation_packages)
    checks = tuple(
        c
        for c in DEFAULT_REGISTRY.all(scope=CheckScope.CORRELATION)
        if c.module.startswith(prefixes)
    )
    return checks, tuple(problems)


@dataclass(frozen=True, slots=True)
class _Context:
    config: MalscopeConfig
    options: ScanOptions
    scorer: Scorer
    correlation: tuple[RegisteredCheck, ...]
    warnings: tuple[str, ...]
    reference_time: str
    config_sha: str


def _target_info(target: Target, run: RootRun) -> TargetInfo:
    return TargetInfo(
        name_display=target.name_display,
        name_raw_b64=target.name_raw_b64,
        size=target.size,
        sha256_before=run.root_sha256_start or "",
        sha256_after=run.root_sha256_end,
        mtime_utc=target.mtime_utc,
    )


def _scan_target(target: Target, ctx: _Context) -> Report:
    run_id = uuid.uuid4().hex
    started = _utc_now()
    t0 = datetime.now(UTC)
    config = ctx.config
    job_config = build_job_config(
        config,
        ctx.options.plugins,
        reference_time_utc=ctx.reference_time,
        log_level=ctx.options.log_level,
    )
    temp_root, _ = safe_temp_root(config.temp_root)
    temp_dir = TEMP_DIRS.create(temp_root)
    try:
        with log_context(run_id=run_id, stage="worker"):
            job = WorkerJob(
                protocol=PROTOCOL_VERSION,
                run_id=run_id,
                root_path=target.path,
                root_display_name=target.name_display,
                root_name_raw_b64=target.name_raw_b64,
                temp_dir=temp_dir,
                config_json=encode_job_config(job_config),
                allowed_plugins=config.allowed_plugins,
            )
            supervisor = Supervisor(
                SupervisorSettings(limits=config.limits, kill_grace_s=ctx.options.kill_grace_s)
            )
            run = supervisor.run_root(job)
    finally:
        TEMP_DIRS.remove(temp_dir)  # symlink-attack safe rmtree (SEC-22)
    if not run.started or run.catalog is None or run.root_id is None:
        raise ScanError(f"target could not be analysed: {run.fatal or 'worker failed to start'}")
    with log_context(run_id=run_id, stage="aggregate"):
        agg = aggregate(
            AggregateInput(
                catalog=run.catalog,
                correlation_checks=ctx.correlation,
                artifacts=run.artifacts,
                nodes=run.nodes,
                done=run.done,
                settings=job_config.settings(),
                limits=config.limits,
                is_enabled=make_enabled_predicate(config.enable, config.disable),
                severity_overrides=config.severity_overrides,
                extra_incomplete_reasons=tuple(run.incomplete_reasons),
                extra_warnings=(*ctx.warnings, *run.warnings),
                exhausted=dict(run.exhausted),
            )
        )
    root = next(a for a in agg.artifacts if a.parent_id is None)
    # ADR-18 source 2 (``CheckSpec.score_points``) only reaches the scorer through the
    # worker catalog; without this call score_points were silently ignored (ANL-27).
    set_metadata = getattr(ctx.scorer, "set_check_metadata", None)
    if callable(set_metadata):
        set_metadata((*run.catalog, *(CheckMeta.from_spec(item.spec) for item in ctx.correlation)))
    with log_context(run_id=run_id, stage="scoring"):
        scoring = _score(
            ctx.scorer,
            ScoringInput(
                run_id=run_id,
                root=root,
                artifacts=agg.artifacts,
                tree=agg.tree,
                findings=agg.findings,
                check_stats=agg.check_stats,
                analysis_incomplete=agg.analysis_incomplete,
                incomplete_reasons=agg.incomplete_reasons,
            ),
        )
    warnings = sorted({*agg.warnings, *scoring.warnings})
    finished = _utc_now()
    return Report(
        schema_version=REPORT_SCHEMA_VERSION,
        run_id=run_id,
        tool=ToolInfo(
            tool_version=__version__,
            catalog_version=CATALOG_VERSION,
            python_version=platform.python_version(),
            dependencies=dict(run.dependency_versions),
            config_sha256=ctx.config_sha,
        ),
        target=_target_info(target, run),
        started_at=started,
        finished_at=finished,
        duration_ms=int((datetime.now(UTC) - t0).total_seconds() * 1000),
        artifacts=agg.artifacts,
        tree=agg.tree,
        check_results=agg.check_results,
        findings=agg.findings,
        check_stats=agg.check_stats,
        finding_stats=agg.finding_stats,
        iocs=agg.iocs,
        scoring=scoring,
        limits_effective=config.limits.as_dict(),
        limit_events=agg.limit_events,
        analysis_incomplete=agg.analysis_incomplete,
        incomplete_reasons=agg.incomplete_reasons,
        integrity_error=run.integrity_error,
        warnings=tuple(warnings),
        reference_time=ctx.reference_time,
        tlp=config.report.tlp,
    )


def _score(scorer: Scorer, inp: ScoringInput) -> ScoringResult:
    try:
        return scorer.score(inp)
    except Exception as exc:
        _log.warning("scorer raised %s; using placeholder", type(exc).__name__)
        return replace(UnavailableScorer().score(inp), warnings=("scoring_error",))


def _context(
    config: MalscopeConfig | None, scorer: Scorer | None, options: ScanOptions | None
) -> _Context:
    cfg = config or MalscopeConfig()
    opts = options or ScanOptions()
    resolved = scorer if scorer is not None else resolve_scorer(cfg)
    if opts.scrub_secret_env:
        scrub_secret_env()
    problems: tuple[str, ...] = ()
    if opts.correlation_checks is not None:
        correlation, problems = opts.correlation_checks, ()
    else:
        correlation, problems = load_correlation(opts.plugins)
    temp_root, temp_warning = safe_temp_root(cfg.temp_root)
    TEMP_DIRS.sweep(temp_root)  # SEC-26: stale malscope-* dirs of this user
    hygiene = tuple(w for w in (python_runtime_warning(), temp_warning) if w is not None)
    for warning in hygiene:
        _log.warning("runtime: %s", warning)
    return _Context(
        config=cfg,
        options=opts,
        scorer=resolved,
        correlation=correlation,
        warnings=(*problems, *hygiene),
        reference_time=opts.reference_time_utc or _utc_now().split(".")[0] + "Z",
        config_sha=config_sha256(cfg),
    )


def scan(
    path: str | os.PathLike[str],
    config: MalscopeConfig | None = None,
    *,
    scorer: Scorer | None = None,
    options: ScanOptions | None = None,
) -> Report:
    """Scan one file and return its :class:`Report`.

    Raises:
        ScanError: The target cannot be opened or the worker never started.
    """
    ctx = _context(config, scorer, options)
    fspath = os.fspath(path)
    try:
        target = describe_target(fspath)
    except OSError as exc:
        raise ScanError(f"cannot stat target: {exc.strerror}") from exc
    return _scan_target(target, ctx)


def scan_many(
    paths: Iterable[str | os.PathLike[str]],
    config: MalscopeConfig | None = None,
    *,
    jobs: int = 1,
    scorer: Scorer | None = None,
    options: ScanOptions | None = None,
) -> BatchResult:
    """Scan files and directories (recursive, symlinks skipped) with ``jobs`` workers."""
    ctx = _context(config, scorer, options)
    intake = collect_targets(
        paths,
        max_files=ctx.config.limits.max_files_per_scan,
        follow_symlinks=ctx.options.follow_symlinks,
    )

    def one(target: Target) -> Report | TargetFailure:
        try:
            return _scan_target(target, ctx)
        except ScanError as exc:
            return TargetFailure(target, str(exc))

    outcomes: Sequence[Report | TargetFailure]
    with ThreadPoolExecutor(max_workers=max(1, jobs)) as pool:
        outcomes = list(pool.map(one, intake.targets))
    reports, same_content = _dedup_reports(o for o in outcomes if isinstance(o, Report))
    return BatchResult(
        reports=reports,
        failures=tuple(o for o in outcomes if isinstance(o, TargetFailure)),
        skipped=intake.skipped,
        files_truncated=intake.truncated,
        duplicates=(*intake.duplicates, *same_content),
    )


def _dedup_reports(
    reports: Iterable[Report],
) -> tuple[tuple[Report, ...], tuple[SkippedTarget, ...]]:
    """Keep the first report per root SHA256; list the others as duplicates (BUG-17)."""
    kept: dict[str, Report] = {}
    dups: list[SkippedTarget] = []
    for report in reports:
        sha = report.target.sha256_before
        first = kept.get(sha) if sha else None
        if first is None:
            kept[sha or report.run_id] = report
            continue
        dups.append(
            SkippedTarget(
                report.target.name_display,
                f"duplicate content (same SHA256 as {first.target.name_display})",
            )
        )
    return tuple(kept.values()), tuple(dups)
