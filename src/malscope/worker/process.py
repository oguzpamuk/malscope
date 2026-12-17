"""Analysis worker main (ADR-07, SEC-01..05, 05_ARCHITECTURE 12.2).

Start-up order, before a single sample byte is read:

1. decode the job (JSON from the trusted parent);
2. scrub secret/proxy environment variables (SEC-72, ST-68);
3. ``setrlimit`` (AS, CPU, NOFILE, CORE; best effort per limit) and ``umask(077)``;
4. install the network guard (SEC-05);
5. import plugin packages (checks, analyzers, extractors) and the type detector;
6. open the root safely and send ``HELLO`` (catalog, dependency versions, SHA256);
7. walk the tree, streaming events; send ``FINISHED`` with the end SHA256.

Worker -> parent traffic is ``send_bytes`` of strict JSON only (SEC-04).
Worker logs are forwarded as ``LOG`` events (single formatter in the parent).
"""

from __future__ import annotations

import contextlib
import logging
import os
from collections.abc import Callable, Iterable, MutableMapping, Sequence
from dataclasses import dataclass, field, replace
from multiprocessing.connection import Connection
from pathlib import Path
from typing import Any, Final, cast

from malscope.analyzers.base import ANALYZERS, AnalyzerInput, AnalyzerSpec
from malscope.core.check import CheckMeta
from malscope.core.context import ByteView, ModelProvider
from malscope.core.deps import OPTIONAL_PACKAGES, version_of
from malscope.core.enums import CheckScope, CheckStatus, LimitName
from malscope.core.models import MAX_EVIDENCE_ITEMS, Artifact, ArtifactNode, CheckResult
from malscope.core.registry import (
    CheckRegistry,
    discover_checks,
    discover_modules,
    load_attribute,
)
from malscope.core.serde import dumps, loads
from malscope.extractors.base import EXTRACTORS, ExtractInput, ExtractorSpec
from malscope.pipeline.engine import CheckEngine, EngineConfig
from malscope.pipeline.intake import RootOpenError, hash_path, open_root
from malscope.pipeline.jobconfig import JobConfig, decode_job_config, make_enabled_predicate
from malscope.pipeline.models_provider import AnalyzerBinding, deps_available
from malscope.pipeline.outcomes import exception_detail, limit_event_for
from malscope.pipeline.walker import (
    ExtractorRun,
    ResumeState,
    RootInput,
    TypeDetectFn,
    Walker,
    fallback_detect,
)
from malscope.safety.limits import Budget, Limits
from malscope.safety.proc import worker_environment
from malscope.safety.regexes import PATTERNS
from malscope.safety.text import for_log
from malscope.worker import netguard
from malscope.worker.protocol import (
    PROTOCOL_VERSION,
    ArtifactDiscovered,
    ArtifactDone,
    EventType,
    WorkerEvent,
    WorkerJob,
)

__all__ = [
    "SECRET_ENV_PREFIXES",
    "IPCEmitter",
    "Plugins",
    "apply_rlimits",
    "harden",
    "load_plugins",
    "run_worker",
    "scrub_environment",
    "worker_main",
]

#: Environment prefixes removed in the worker (SEC-72, 04_SECURITY SEC-03 skeleton).
SECRET_ENV_PREFIXES: Final = (
    "ANTHROPIC_",
    "MALSCOPE_AI_",
    "MALSCOPE_LLM_",
    "MALSCOPE_REDACTION_",
    "OPENAI_",
    "AWS_",
    "AZURE_",
    "GOOGLE_APPLICATION_CREDENTIALS",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "FTP_PROXY",
)
_LOG_SEP: Final = "|"


def scrub_environment(environ: MutableMapping[str, str] | None = None) -> tuple[str, ...]:
    """Keep only allowlisted variables (SEC-72, SECBUG-04); returns removed names (never values).

    The supervisor already spawns the worker with the allowlisted environment
    (``safety.proc.restricted_environ``), so ``/proc/self/environ`` holds no
    secret; this is the in-process second line of defence.
    """
    env = os.environ if environ is None else environ
    allowed = worker_environment(env)
    removed = [
        k for k in list(env) if k not in allowed or k.upper().startswith(SECRET_ENV_PREFIXES)
    ]
    for key in removed:
        del env[key]
    return tuple(sorted(removed))


#: Threads/processes the worker may add on top of the user's current tasks.
_NPROC_HEADROOM: Final = 256


def _nproc_limit() -> int:
    """``RLIMIT_NPROC`` for the worker: tasks of this uid now + headroom (Linux)."""
    getuid = getattr(os, "getuid", None)
    uid = getuid() if getuid is not None else -1
    count = 0
    try:
        pids = [p for p in Path("/proc").iterdir() if p.name.isdigit()]
    except OSError:
        return 4096
    for pid in pids:
        try:
            status = (pid / "status").read_text("ascii", "replace")[:4096]
        except OSError:
            continue
        fields = dict(line.split(":", 1) for line in status.splitlines() if ":" in line)
        if fields.get("Uid", "").split()[:1] == [str(uid)]:
            count += int(fields.get("Threads", "1").strip() or 1)
    return count + _NPROC_HEADROOM


def apply_rlimits(limits: Limits) -> tuple[str, ...]:
    """Apply worker rlimits (SEC-02); returns names that could not be applied."""
    try:
        import resource
    except ImportError:  # pragma: no cover - non-POSIX
        return ("resource_unavailable",)
    wanted = {
        "RLIMIT_CORE": (0, 0),
        "RLIMIT_AS": (limits.worker_as_bytes, limits.worker_as_bytes),
        "RLIMIT_CPU": (limits.worker_cpu_s, limits.worker_cpu_s + 5),
        "RLIMIT_NOFILE": (256, 256),
        # SECBUG-15: the worker writes no files (IPC only) and needs only its
        # check threads; a compromised parser can neither fill the disk nor
        # fork-bomb (NPROC is per uid: current tasks + headroom; root is exempt).
        "RLIMIT_FSIZE": (limits.max_child_in_memory, limits.max_child_in_memory),
        "RLIMIT_NPROC": (_nproc_limit(),) * 2,
    }
    failed: list[str] = []
    for name, (soft, hard) in wanted.items():
        res = getattr(resource, name, None)
        if res is None:
            failed.append(name)
            continue
        try:
            _, cur_hard = resource.getrlimit(res)
            if cur_hard != resource.RLIM_INFINITY:
                hard = min(hard, cur_hard)
                soft = min(soft, hard)
            resource.setrlimit(res, (soft, hard))
        except (ValueError, OSError):
            failed.append(name)
    return tuple(failed)


def harden(limits: Limits) -> tuple[str, ...]:
    """Environment scrub, rlimits, umask, network guard. Returns rlimit failures."""
    scrub_environment()
    failed = apply_rlimits(limits)
    os.umask(0o077)
    netguard.install()
    return failed


# --------------------------------------------------------------------------- #
# IPC
# --------------------------------------------------------------------------- #


class IPCEmitter:
    """Serialises :class:`WorkerEvent` objects to the parent (``send_bytes`` + JSON).

    Implements the walker's ``EventEmitter`` protocol. An ``ArtifactDone`` that
    exceeds ``max_ipc_message_bytes`` is shrunk (evidence, then drafts) so the
    counting invariant survives (I-5).
    """

    def __init__(self, conn: Connection, limits: Limits) -> None:
        self._conn = conn
        self._limits = limits
        self._seq = 0

    def emit(self, type_: EventType, **fields: Any) -> None:
        """Send one event."""
        self._seq += 1
        event = WorkerEvent(protocol=PROTOCOL_VERSION, type=type_, seq=self._seq, **fields)
        data = dumps(event).encode("ascii")
        if len(data) > self._limits.max_ipc_message_bytes:
            if event.artifact_done is None:
                self._seq -= 1
                return
            data = self._shrunk(event)
        self._conn.send_bytes(data)

    def _shrunk(self, event: WorkerEvent) -> bytes:
        done = event.artifact_done
        assert done is not None  # noqa: S101 - guarded by caller
        smaller = replace(
            done,
            drafts=tuple(
                replace(d, draft=replace(d.draft, evidence=d.draft.evidence[:MAX_EVIDENCE_ITEMS]))
                for d in done.drafts
            ),
        )
        data = dumps(replace(event, artifact_done=smaller)).encode("ascii")
        if len(data) <= self._limits.max_ipc_message_bytes:
            return data
        results = tuple(
            (
                CheckResult(
                    check_id=r.check_id,
                    artifact_id=r.artifact_id,
                    status=CheckStatus.ERROR,
                    detail="ipc_message_too_large",
                    duration_ms=r.duration_ms,
                )
                if r.status is CheckStatus.HIT
                else r
            )
            for r in done.check_results
        )
        event_limit = limit_event_for(
            LimitName.IPC_MESSAGE, self._limits, done.artifact.id, "artifact_done shrunk"
        )
        minimal = replace(
            done,
            check_results=results,
            drafts=(),
            features_json="{}",
            limit_events=(*done.limit_events[:100], event_limit),
        )
        return dumps(replace(event, artifact_done=minimal)).encode("ascii")

    # walker EventEmitter -------------------------------------------------
    def discovered(self, artifact: Artifact, node: ArtifactNode) -> None:
        """``ARTIFACT_DISCOVERED``."""
        self.emit(
            EventType.ARTIFACT_DISCOVERED,
            discovered=ArtifactDiscovered(artifact=artifact, node=node),
        )

    def started(self, artifact_id: str, phase: str) -> None:
        """``ARTIFACT_STARTED`` (arms the per-artifact watchdog in the parent)."""
        self.emit(EventType.ARTIFACT_STARTED, artifact_id=artifact_id, phase=phase)

    def done(self, done: ArtifactDone) -> None:
        """``ARTIFACT_DONE``."""
        self.emit(EventType.ARTIFACT_DONE, artifact_id=done.artifact.id, artifact_done=done)

    def log(self, level: str, message: str) -> None:
        """``LOG`` event: ``"<level>|<message>"``, sanitised and bounded."""
        self.emit(EventType.LOG, message=f"{level}{_LOG_SEP}{for_log(message)}")


class _IPCLogHandler(logging.Handler):
    """Forwards worker log records to the parent as ``LOG`` events."""

    def __init__(self, emitter: IPCEmitter, level: int) -> None:
        super().__init__(level)
        self._emitter = emitter

    def emit(self, record: logging.LogRecord) -> None:
        try:
            self._emitter.log(record.levelname.lower(), record.getMessage())
        except Exception:
            self.handleError(record)


# --------------------------------------------------------------------------- #
# Plugins
# --------------------------------------------------------------------------- #


@dataclass(slots=True)
class Plugins:
    """Loaded worker plugins."""

    registry: CheckRegistry
    analyzers: dict[str, AnalyzerBinding]
    extractors: tuple[ExtractorSpec, ...]
    detect: TypeDetectFn
    problems: list[str] = field(default_factory=list)


def _binding(spec: AnalyzerSpec[object]) -> AnalyzerBinding:
    def parse(artifact: Artifact, data: ByteView, limits: Limits, budget: Budget) -> object:
        return spec.fn(AnalyzerInput(artifact=artifact, data=data, limits=limits, budget=budget))

    return AnalyzerBinding(
        name=spec.key.name,
        applies_to=frozenset(spec.applies_to),
        requires=spec.requires,
        parse=parse,
    )


class RegistryExtractorSource:
    """Adapter from ``EXTRACTORS`` specs to the walker's ``ExtractorSource``."""

    def __init__(
        self,
        specs: Sequence[ExtractorSpec],
        limits: Limits,
        budget: Budget,
        passwords: tuple[str, ...],
        available: Callable[[str], bool] = deps_available,
    ) -> None:
        self._specs = tuple(sorted(specs, key=lambda s: s.name))
        self._limits = limits
        self._budget = budget
        self._passwords = passwords
        self._available = available

    def for_artifact(
        self, artifact: Artifact, data: ByteView, models: ModelProvider
    ) -> Sequence[ExtractorRun]:
        """Applicable extractors whose optional packages are installed."""
        runs: list[ExtractorRun] = []
        for spec in self._specs:
            if artifact.real_type not in spec.applies_to:
                continue
            if not all(self._available(p) for p in spec.requires):
                continue
            inp = ExtractInput(
                artifact=artifact,
                data=data,
                models=models,
                limits=self._limits,
                budget=self._budget,
                passwords=self._passwords,
            )
            runs.append((spec.name, _thunk(spec, inp)))
        return tuple(runs)


def _thunk(spec: ExtractorSpec, inp: ExtractInput) -> Callable[[], Iterable[object]]:
    def run() -> Iterable[object]:
        return spec.fn(inp)

    return run


def _resolve_detector(ref: str, problems: list[str]) -> TypeDetectFn:
    module, _, attr = ref.partition(":")
    found: Any
    try:
        found = load_attribute(module, attr or "detect", optional=True)
    except Exception as exc:
        problems.append(f"typedetect_import_failed: {exception_detail(exc)}")
        found = None
    if not callable(found):
        problems.append("typedetect_unavailable")
        return fallback_detect
    return cast(TypeDetectFn, found)


def load_plugins(job: JobConfig, allowed_plugins: Iterable[str]) -> Plugins:
    """Import check/analyzer/extractor packages (fixed lists) and the type detector."""
    problems: list[str] = []

    def on_error(module: str, exc: Exception) -> None:
        problems.append(f"plugin_import_failed: {module}: {exception_detail(exc)}")

    discover_modules(job.analyzer_packages, optional=True, on_error=on_error)
    discover_modules(job.extractor_packages, optional=True, on_error=on_error)
    discover_modules(job.check_packages, optional=True, on_error=on_error)
    registry = discover_checks(allowed_plugins=allowed_plugins, packages=())
    detect = _resolve_detector(job.type_detector, problems)
    analyzers = {spec.key.name: _binding(spec) for _, spec in ANALYZERS.items()}
    extractors = tuple(spec for _, spec in EXTRACTORS.items())
    return Plugins(registry, analyzers, extractors, detect, problems)


# --------------------------------------------------------------------------- #
# Main
# --------------------------------------------------------------------------- #


def _catalog(registry: CheckRegistry) -> tuple[CheckMeta, ...]:
    return tuple(CheckMeta.from_spec(c.spec) for c in registry.all(scope=CheckScope.ARTIFACT))


def run_worker(conn: Connection, job: WorkerJob) -> bool:
    """Run one root. Returns True if the worker became dirty (must exit hard)."""
    config = decode_job_config(job.config_json)
    limits = config.limits
    emitter = IPCEmitter(conn, limits)
    rlimit_failures = harden(limits)
    handler = _IPCLogHandler(emitter, config.log_level)
    logging.getLogger().addHandler(handler)
    logging.getLogger().setLevel(config.log_level)
    log = logging.getLogger("malscope.worker")
    for failure in rlimit_failures:
        log.info("rlimit not applied: %s", failure)
    plugins = load_plugins(config, job.allowed_plugins)
    for problem in plugins.problems:
        log.warning("%s", problem)
    budget = Budget(limits)
    root = open_root(job.root_path, limits, budget)
    emitter.emit(
        EventType.HELLO,
        check_catalog=_catalog(plugins.registry),
        dependency_versions={name: version_of(name) for name in sorted(OPTIONAL_PACKAGES)},
        root_sha256=root.sha256_full,
    )
    engine = CheckEngine(
        plugins.registry,
        EngineConfig(
            limits=limits,
            settings=config.settings(),
            patterns=PATTERNS,
            is_enabled=make_enabled_predicate(config.enable, config.disable),
        ),
        budget,
    )
    walker = Walker(
        engine=engine,
        detect=plugins.detect,
        extractors=RegistryExtractorSource(
            plugins.extractors, limits, budget, config.archive_passwords
        ),
        analyzers=plugins.analyzers,
        limits=limits,
        budget=budget,
        emitter=emitter,
        resume=ResumeState(
            known_artifact_ids=job.known_artifact_ids,
            known_node_ids=job.known_node_ids,
            completed_sha256=frozenset(job.completed_sha256),
            poisoned=job.poisoned,
        ),
        type_pack_families=plugins.registry.families_with_type_pack(),
    )
    result = walker.run(
        RootInput(
            view=root.view,
            display_name=job.root_display_name,
            truncated=root.truncated,
            declared_size=root.declared_size,
        )
    )
    emitter.emit(EventType.FINISHED, incomplete=result.dirty, root_sha256=hash_path(job.root_path))
    return result.dirty


def worker_main(conn: Connection, job_json: str) -> None:
    """Spawned process body: run the job, report ``FATAL`` on unexpected errors."""
    dirty = False
    try:
        job = loads(WorkerJob, job_json)
        if job.protocol != PROTOCOL_VERSION:
            raise ValueError("protocol mismatch")
        dirty = run_worker(conn, job)
    except RootOpenError as exc:
        _fatal(conn, f"root_open_failed: {for_log(exc)}")
    except BaseException as exc:
        _fatal(conn, f"worker_error: {exception_detail(exc)}")
    finally:
        with contextlib.suppress(OSError):
            conn.close()
    if dirty:
        # A check thread is stuck; never wait for it at interpreter shutdown.
        os._exit(0)


def _fatal(conn: Connection, message: str) -> None:
    event = WorkerEvent(
        protocol=PROTOCOL_VERSION, type=EventType.FATAL, seq=1_000_000_000, message=message
    )
    with contextlib.suppress(OSError, ValueError):
        conn.send_bytes(dumps(event).encode("ascii"))
