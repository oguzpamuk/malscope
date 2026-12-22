"""``malscope scan`` (05_ARCHITECTURE §15.2).

Order: args -> config (WP-1 ``config.loader``: CLI > env > ``--config`` >
user config > defaults) -> API key resolution (ADR-04) and removal of the key
variables from ``os.environ`` before any worker is spawned (SEC-72) ->
``ScoringService`` -> WP-1 orchestrator -> reporters -> atomic 0600 writes ->
console summary -> exit code (precedence ``2 > 1 > 3 > 10 > 0``).

The orchestrator is imported lazily from ``malscope.pipeline.orchestrator``;
its expected call shape is documented in :func:`_call_orchestrator`.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import logging
import os
import re
import sys
from collections.abc import Sequence
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Final

from malscope.config.schema import (
    AI_KEY_ENV,
    ANTHROPIC_KEY_ENV,
    TLP_NO_HASHES,
    MalscopeConfig,
    resolve_api_key,
)
from malscope.core.enums import ExitCode, Severity
from malscope.core.errors import ConfigError
from malscope.core.models import Report
from malscope.intel.service import IntelService, attach, take_intel_keys
from malscope.reporting.base import Reporter
from malscope.reporting.console import ConsoleReporter, render_batch_summary
from malscope.reporting.html import HtmlReporter
from malscope.reporting.json_report import JsonReporter
from malscope.reporting.markdown import MarkdownReporter
from malscope.reporting.writer import report_path, write_private_text
from malscope.safety.render import for_name, for_terminal
from malscope.safety.runtime import root_warning
from malscope.safety.secrets import SecretValue
from malscope.safety.text import for_log
from malscope.scoring.decide import AIFlags
from malscope.scoring.service import ScoringOptions, ScoringService

__all__ = ["ScanRun", "build_overrides", "exit_code", "parse_size", "run_scan"]

log = logging.getLogger("malscope.cli")

_SIZE_RE: Final = re.compile(r"(?i)\A\s*(\d+)\s*(b|kb|k|mb|m|gb|g)?\s*\Z")
_SIZE_MULT: Final = {
    "b": 1,
    "k": 1024,
    "kb": 1024,
    "m": 1024**2,
    "mb": 1024**2,
    "g": 1024**3,
    "gb": 1024**3,
}
_FILE_FORMATS: Final = ("json", "md", "html")


@dataclass(frozen=True, slots=True)
class ScanRun:
    """Normalised orchestrator result.

    Attributes:
        reports: One report per analysed root.
        failed: ``name: reason`` of targets the worker could not analyse (exit 3).
        internal_error: An unexpected error happened (exit 1).
        rejected: ``name: reason`` of command-line paths that were not scanned
            (missing, unreadable, symlink without ``--follow-symlinks``, FIFO ...);
            exit 3, or exit 2 when nothing at all could be scanned.
        skipped: ``name: reason`` of files skipped while walking a directory
            (symlinks, special files; FR-05) - warnings, not failures.
        duplicates: ``name: reason`` of repeated targets scanned once (BUG-17).
        truncated: ``--max-files`` / ``limits.max_files_per_scan`` cut the listing (FR-01).
        max_files: The effective file cap (for the truncation message).
    """

    reports: tuple[Report, ...]
    failed: tuple[str, ...] = ()
    internal_error: bool = False
    rejected: tuple[str, ...] = ()
    skipped: tuple[str, ...] = ()
    duplicates: tuple[str, ...] = ()
    truncated: bool = False
    max_files: int = 0

    @property
    def no_targets(self) -> bool:
        """True if nothing could even be attempted (every path skipped / empty input)."""
        return not self.reports and not self.failed and not self.internal_error

    @property
    def not_analysed(self) -> tuple[str, ...]:
        """Every target named by the user that has no report (failed + rejected)."""
        return (*self.rejected, *self.failed)

    def warnings(self) -> tuple[str, ...]:
        """Batch-level warnings for stderr and ``summary.json``."""
        out = [f"skipped: {s}" for s in self.skipped]
        out += [f"duplicate target scanned once: {d}" for d in self.duplicates]
        if self.truncated:
            out.append(
                f"--max-files limit ({self.max_files}) reached; listing stopped, "
                "remaining files were not scanned"
            )
        return tuple(out)


def parse_size(text: str) -> int:
    """Parse ``512MB``/``10k``/``1048576`` into bytes."""
    m = _SIZE_RE.match(text)
    if m is None:
        raise ConfigError(f"invalid size {text!r} (examples: 512MB, 10k, 1048576)")
    return int(m.group(1)) * _SIZE_MULT[(m.group(2) or "b").lower()]


def build_overrides(args: argparse.Namespace) -> dict[str, Any]:
    """CLI values in TOML document shape (highest precedence, FR-44)."""
    size = parse_size(args.max_file_size) if args.max_file_size is not None else None
    limit_values = {
        "max_depth": args.max_depth,
        "max_root_size": size,
        "root_timeout_s": args.timeout,
        "max_files_per_scan": args.max_files,
    }
    check_values = {
        "enable": list(args.enable),
        "disable": list(args.disable),
        "yara_rule_dirs": list(args.yara_rules),
    }
    doc: dict[str, Any] = {}
    limits = {k: v for k, v in limit_values.items() if v is not None}
    checks = {k: v for k, v in check_values.items() if v}
    if limits:
        doc["limits"] = limits
    if checks:
        doc["checks"] = checks
    if args.ai_provider:
        doc["ai"] = {"provider": args.ai_provider}
    if getattr(args, "tlp", None):
        doc["report"] = {"tlp": args.tlp}
    return doc


def _take_api_key(config: MalscopeConfig, *, use_store: bool = False) -> SecretValue | None:
    """Resolve the key (ADR-04) and delete both variables from ``os.environ`` (SEC-72).

    ``use_store`` also consults ``malscope auth login`` storage; the CLI sets it
    only when the AI stage can run, so ``--offline``/``--no-ai`` never touch
    the credential store.
    """
    raw, source = resolve_api_key(config.ai, use_store=use_store)
    for name in (AI_KEY_ENV, ANTHROPIC_KEY_ENV):
        os.environ.pop(name, None)
    return SecretValue(raw, source) if raw else None


def _call_orchestrator(
    paths: Sequence[str],
    config: MalscopeConfig,
    scorer: ScoringService,
    args: argparse.Namespace,
) -> ScanRun:
    """Call WP-1's ``malscope.pipeline.orchestrator.scan_many`` and normalise the result."""
    from malscope.pipeline.orchestrator import ScanOptions, scan_many

    if args.keep_extracted:
        log.warning("--keep-extracted is not supported by this pipeline build")
    if not args.allow_root and root_warning() is not None:
        log.warning(
            "running as root: use an unprivileged, isolated account (SEC-06); "
            "--allow-root silences this warning"
        )
    result = scan_many(
        list(paths),
        config,
        jobs=max(1, args.jobs),
        scorer=scorer,
        options=ScanOptions(follow_symlinks=args.follow_symlinks),
    )
    failed = tuple(f"{f.target.name_display}: {f.reason}" for f in getattr(result, "failures", ()))
    rejected: list[str] = []
    skipped: list[str] = []
    for item in getattr(result, "skipped", ()):
        text = f"{item.path_display}: {item.reason}"
        (rejected if getattr(item, "explicit", False) else skipped).append(text)
    duplicates = tuple(f"{d.path_display}: {d.reason}" for d in getattr(result, "duplicates", ()))
    return ScanRun(
        tuple(result.reports),
        failed,
        rejected=tuple(rejected),
        skipped=tuple(skipped),
        duplicates=duplicates,
        truncated=bool(getattr(result, "files_truncated", False)),
        max_files=config.limits.max_files_per_scan,
    )


def _outputs(
    report: Report, args: argparse.Namespace, out_dir: Path, multi: bool, defaults: Sequence[str]
) -> list[tuple[str, Path]]:
    explicit = {fmt: getattr(args, fmt) for fmt in _FILE_FORMATS}
    any_explicit = any(v is not None for v in explicit.values())
    sha = report.target.sha256_before
    out: list[tuple[str, Path]] = []
    for fmt in _FILE_FORMATS:
        value = explicit[fmt]
        if value is None:
            if any_explicit or fmt not in defaults:
                continue
            value = ""
        if value == "":
            out.append((fmt, report_path(out_dir, sha, fmt)))
        elif multi:
            out.append((fmt, report_path(Path(value), sha, fmt)))
        else:
            out.append((fmt, Path(value)))
    return out


def fail_on_hit(reports: Sequence[Report], fail_on: str) -> bool:
    """True if a counted (not suppressed) finding has severity >= ``fail_on`` (AC-25, BUG-08)."""
    threshold = Severity(fail_on).rank
    return any(
        f.suppressed_by is None and f.severity.rank >= threshold
        for r in reports
        for f in r.findings
    )


def exit_code(run: ScanRun, *, fail_on: str | None, write_failed: bool) -> int:
    """Exit code with precedence ``2 > 1 > 3 > 10 > 0``.

    ``2``: no target could be scanned at all (every path missing/skipped).
    ``10``: ``--fail-on SEV`` and at least one counted finding of severity >= SEV.
    """
    if run.no_targets:
        return int(ExitCode.USAGE)
    if run.internal_error:
        return int(ExitCode.INTERNAL)
    if run.not_analysed or write_failed or any(r.integrity_error for r in run.reports):
        return int(ExitCode.TARGET_FAILED)
    if fail_on is not None and fail_on_hit(run.reports, fail_on):
        return int(ExitCode.FAIL_ON_THRESHOLD)
    return int(ExitCode.OK)


def _summary_json(
    reports: Sequence[Report], rendered: dict[str, str], run: ScanRun | None = None
) -> str:
    rows = [
        {
            "sha256": r.target.sha256_before,
            "name": r.target.name_display,
            "real_type": r.artifacts[0].real_type.value if r.artifacts else None,
            "findings": dict(r.finding_stats.by_severity),
            "final_score": r.scoring.final_score,
            "verdict": r.scoring.verdict.value,
            "report_sha256": (
                hashlib.sha256(rendered[r.target.sha256_before].encode()).hexdigest()
                if r.target.sha256_before in rendered
                else None
            ),
        }
        for r in sorted(reports, key=lambda r: (-r.scoring.final_score, r.target.sha256_before))
    ]
    doc: dict[str, Any] = {"schema": "malscope.summary/1", "files": rows}
    if run is not None:
        doc["failed"] = list(run.not_analysed)
        doc["skipped"] = list(run.skipped)
        doc["duplicates"] = list(run.duplicates)
        doc["truncated"] = run.truncated
        doc["warnings"] = list(run.warnings())
    return json.dumps(doc, ensure_ascii=True, indent=2) + "\n"


def _setup_logging(args: argparse.Namespace, fmt: str) -> Any:
    try:
        from malscope.logs import setup_logging
    except ImportError:  # pragma: no cover - WP-1 module missing
        logging.basicConfig(level=logging.WARNING)
        return None
    return setup_logging(args.verbose, fmt)


def _intel_progress(message: str) -> None:
    print(f"malscope: {for_name(message, 300)}", file=sys.stderr)


def _with_intel(run: ScanRun, intel: IntelService, *, offline: bool, disabled: bool) -> ScanRun:
    """Attach the threat-intelligence section to every report (never fails the scan)."""
    out: list[Report] = []
    for report in run.reports:
        try:
            out.append(attach(report, intel.run(report, offline=offline, disabled=disabled)))
        except Exception as exc:  # defensive: a lookup bug must not lose the report
            log.error("threat intel failed: %s", type(exc).__name__)
            out.append(report)
    for provider, problem in intel.provider_problems().items():
        print(
            f"malscope: warning: threat intel: {provider}: {problem}; "
            "its remaining lookups were skipped",
            file=sys.stderr,
        )
    return replace(run, reports=tuple(out))


def run_scan(args: argparse.Namespace) -> int:  # noqa: C901 - linear CLI flow
    """Execute ``malscope scan`` and return the exit code."""
    redactor = _setup_logging(args, args.log_format or "text")
    try:
        from malscope.config.loader import load_config

        loaded = load_config(config_file=args.config, cli_overrides=build_overrides(args))
    except ConfigError as exc:
        print(
            f"malscope: configuration error: {for_name(exc, 400)}",
            file=sys.stderr,
        )
        return int(ExitCode.USAGE)
    if args.log_format is None and loaded.log_format != "text":
        redactor = _setup_logging(args, loaded.log_format)
    for w in loaded.warnings:
        log.warning("config: %s", for_log(w, 300))
    config = loaded.config
    offline = args.offline or loaded.offline
    ai_may_run = config.ai.enabled and not offline and not args.no_ai
    key = _take_api_key(config, use_store=ai_may_run)
    if key is not None and redactor is not None:
        for variant in key.variants():
            redactor.add_secret(variant)
    intel_may_run = (
        config.intel.enabled
        and not offline
        and not args.no_intel
        and (config.report.tlp or "") not in TLP_NO_HASHES
    )
    intel_keys = take_intel_keys(use_store=intel_may_run)
    if redactor is not None:
        for secret in intel_keys.values():
            for variant in secret.variants():
                redactor.add_secret(variant)
    intel = IntelService(
        config.intel,
        intel_keys,
        progress=None if args.quiet else _intel_progress,
        blocked_domains=(*config.ioc_allowlist, *config.redaction.internal_domains),
    )
    options = ScoringOptions(
        flags=AIFlags(offline=offline, no_ai=args.no_ai, force_ai=args.ai),
        provider=args.ai_provider,
        debug_payload_path=args.debug_ai_payload,
    )
    scorer = ScoringService(config, options=options, api_key=key)
    try:
        run = _call_orchestrator(args.paths, config, scorer, args)
    except ConfigError as exc:
        print(
            f"malscope: usage error: {for_name(exc, 400)}",
            file=sys.stderr,
        )
        return int(ExitCode.USAGE)
    except ImportError as exc:
        print(
            "malscope: could not load the pipeline module: "
            f"{for_terminal(exc, 200, defang_iocs=False)}",
            file=sys.stderr,
        )
        return int(ExitCode.INTERNAL)
    except Exception as exc:
        log.error("internal error: %s: %s", type(exc).__name__, for_log(exc))
        print(f"malscope: internal error ({type(exc).__name__})", file=sys.stderr)
        return int(ExitCode.INTERNAL)

    run = _with_intel(run, intel, offline=offline, disabled=args.no_intel)
    for name in run.not_analysed:
        print(
            f"malscope: could not analyse: {for_name(name, 300)}",
            file=sys.stderr,
        )
    for warning in run.warnings():
        print(f"malscope: warning: {for_name(warning, 400)}", file=sys.stderr)
    if run.no_targets:
        print("malscope: no scannable target found", file=sys.stderr)
        return exit_code(run, fail_on=args.fail_on, write_failed=False)
    out_dir = Path(args.out_dir or config.report.out_dir)
    _warn_out_dir_inside_targets(out_dir, args.paths)
    multi = (
        len(args.paths) > 1
        or len(run.reports) + len(run.not_analysed) > 1
        or any(Path(p).is_dir() for p in args.paths)
    )
    min_sev = Severity(args.min_severity or config.report.min_severity)
    defaults = tuple(f for f in config.report.formats if f in _FILE_FORMATS)
    reporters: dict[str, Reporter] = {
        "json": JsonReporter(),
        "md": MarkdownReporter(min_severity=min_sev),
        "html": HtmlReporter(min_severity=min_sev),
    }
    write_failed = False
    rendered_json: dict[str, str] = {}
    color = not args.no_color and sys.stdout.isatty() and "NO_COLOR" not in os.environ
    for report in run.reports:
        written: list[str] = []
        for fmt, path in _outputs(report, args, out_dir, multi, defaults):
            text = reporters[fmt].render(report)
            if fmt == "json":
                rendered_json[report.target.sha256_before] = text
            try:
                write_private_text(path, text)
                written.append(str(path))
            except OSError as exc:
                write_failed = True
                log.error("cannot write report %s: %s", for_log(path), type(exc).__name__)
        if not args.quiet:
            console = ConsoleReporter(
                color=color,
                min_severity=min_sev,
                max_rows=None if args.all_findings or args.verbose else 10,
                details=args.verbose > 0,
                report_paths=written,
            )
            sys.stdout.write(console.render(report))
    if multi and not args.quiet:
        sys.stdout.write(
            render_batch_summary(
                run.reports,
                failed=run.not_analysed,
                warnings=run.warnings(),
            )
        )
    if multi and rendered_json:
        try:
            write_private_text(
                out_dir / "summary.json", _summary_json(run.reports, rendered_json, run)
            )
        except OSError as exc:
            write_failed = True
            log.error("cannot write summary.json: %s", type(exc).__name__)
    return exit_code(run, fail_on=args.fail_on, write_failed=write_failed)


def _warn_out_dir_inside_targets(out_dir: Path, paths: Sequence[str]) -> None:
    """Warn when reports would be written inside a scanned directory (CR-09).

    Reports there would be picked up by the next scan of the same directory
    and mix sample-derived IOCs into the analysed tree.
    """
    try:
        resolved = out_dir.resolve()
    except OSError:
        return
    for raw in paths:
        try:
            target = Path(raw).resolve()
        except OSError:
            continue
        if target.is_dir() and (resolved == target or target in resolved.parents):
            print(
                "malscope: warning: the report directory is inside a scanned directory "
                f"({for_name(out_dir, 200)}); choose another directory with -o",
                file=sys.stderr,
            )
            return
