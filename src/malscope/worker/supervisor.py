"""Worker supervisor: spawn, watchdog, hard kill and resume (ADR-07, 05_ARCHITECTURE 12.3/12.4).

* One fresh ``spawn`` worker per root attempt (no fork: no inherited secrets).
* IPC: ``Pipe(duplex=False)``; the parent only uses ``poll``/``recv_bytes``
  with ``maxlength`` and strict :func:`~malscope.core.serde.loads` (SEC-04).
  Any size/schema/sequence violation kills the worker as compromised and is
  never resumed.
* L3 per-artifact watchdog: ``ARTIFACT_STARTED(id, phase)`` arms a deadline of
  ``artifact_timeout_s``; on expiry SIGTERM, ``kill_grace_s`` later SIGKILL,
  the artifact is *poisoned* at that phase and a new worker resumes.
* L4 root deadline (``root_timeout_s``): hard kill, no resume.
* A worker that exits early after a stuck check (``FINISHED(incomplete)``) or
  crashes (EOF without ``FINISHED``) is resumed too, at most
  ``max_worker_restarts`` times.

The supervisor imports only :mod:`malscope.worker.entry` (trampoline), so the
orchestrator never imports sample-touching code (RV-01).
"""

from __future__ import annotations

import contextlib
import logging
import multiprocessing
import time
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from multiprocessing.connection import Connection
from typing import Any, Final

from malscope.core.check import CheckMeta
from malscope.core.errors import SerdeError
from malscope.core.ids import ARTIFACT_ID_RE, NODE_ID_RE, SHA256_RE
from malscope.core.models import Artifact, ArtifactNode
from malscope.core.serde import dumps, loads
from malscope.safety.limits import Limits
from malscope.safety.proc import restricted_environ
from malscope.safety.text import for_log
from malscope.worker.entry import worker_entry
from malscope.worker.protocol import (
    PROTOCOL_VERSION,
    ArtifactDone,
    EventType,
    WorkerEvent,
    WorkerJob,
)

__all__ = ["PHASES", "RootRun", "Supervisor", "SupervisorSettings"]

PHASES: Final = frozenset({"analyze", "extract", "checks"})
_MAX_LOGS: Final = 1000
_log = logging.getLogger("malscope.supervisor")


class _Violation(Exception):
    """IPC contract violation by the worker (treated as compromised)."""


@dataclass(frozen=True, slots=True)
class SupervisorSettings:
    """Supervisor knobs.

    Attributes:
        limits: Effective limits (timeouts, restarts, IPC size).
        kill_grace_s: Wait between SIGTERM and SIGKILL (default 2 s).
        start_method: ``spawn`` (SEC-01); configurable only for tests.
    """

    limits: Limits
    kill_grace_s: float = 2.0
    start_method: str = "spawn"


@dataclass(slots=True)
class RootRun:
    """Accumulated, validated worker output for one root across attempts."""

    catalog: tuple[CheckMeta, ...] | None = None
    dependency_versions: dict[str, str | None] = field(default_factory=dict)
    artifacts: dict[str, Artifact] = field(default_factory=dict)
    nodes: dict[str, ArtifactNode] = field(default_factory=dict)
    done: dict[str, ArtifactDone] = field(default_factory=dict)
    sha_to_id: dict[str, str] = field(default_factory=dict)
    root_sha256_start: str | None = None
    root_sha256_end: str | None = None
    integrity_error: bool = False
    attempts: int = 0
    poisoned: dict[str, str] = field(default_factory=dict)
    #: Artifacts whose analysis was killed (watchdog, fatal, crash, root deadline):
    #: artifact id -> ``"<reason>:<phase>"``; aggregate turns them into a counted
    #: anti-evasion finding (SEC-17, SECBUG-02).
    exhausted: dict[str, str] = field(default_factory=dict)
    known_node_ids: dict[str, str] = field(default_factory=dict)
    incomplete_reasons: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    logs: list[tuple[str, str]] = field(default_factory=list)
    finished: bool = False
    fatal: str | None = None
    ipc_violation: bool = False

    @property
    def root_id(self) -> str | None:
        """Artifact id of the root (``A-0001`` normally)."""
        for art in self.artifacts.values():
            if art.parent_id is None:
                return art.id
        return None

    @property
    def started(self) -> bool:
        """True once a valid ``HELLO`` was received."""
        return self.catalog is not None


@dataclass(slots=True)
class _Attempt:
    seq: int = 0
    hello: bool = False
    finished: bool = False
    dirty: bool = False
    current: tuple[str, str, float] | None = None  # (artifact id, phase, started)
    outcome: str = ""  # finished | dirty | watchdog | crash | root_timeout | violation | fatal


class Supervisor:
    """Runs workers for roots (one :meth:`run_root` call per root).

    Args:
        settings: Supervisor settings.
        clock: Monotonic clock (injectable).
        target: Spawn target (default :func:`malscope.worker.entry.worker_entry`).
    """

    def __init__(
        self,
        settings: SupervisorSettings,
        *,
        clock: Callable[[], float] = time.monotonic,
        target: Callable[[Connection, str], None] = worker_entry,
    ) -> None:
        self.settings = settings
        self._clock = clock
        self._target = target
        self._ctx: Any = multiprocessing.get_context(settings.start_method)

    # ------------------------------------------------------------------ #
    def run_root(self, job: WorkerJob) -> RootRun:
        """Run (and resume) workers for ``job`` until finished or out of budget."""
        limits = self.settings.limits
        state = RootRun()
        deadline = self._clock() + limits.root_timeout_s
        max_attempts = 1 + limits.max_worker_restarts
        while state.attempts < max_attempts:
            state.attempts += 1
            attempt_job = self._resume_job(job, state)
            attempt = self._run_attempt(attempt_job, state, deadline)
            if attempt.outcome == "finished":
                state.finished = True
                break
            if attempt.outcome in ("violation", "root_timeout") or not state.started:
                break
            if attempt.outcome == "fatal" and attempt.current is None:
                break
            if self._clock() >= deadline:
                state.incomplete_reasons.append("root_timeout")
                break
        else:
            state.incomplete_reasons.append("worker_restarts_exhausted")
        self._drop_orphans(state)
        state.incomplete_reasons = sorted(set(state.incomplete_reasons))
        return state

    def _resume_job(self, job: WorkerJob, state: RootRun) -> WorkerJob:
        if state.attempts == 1:
            return job
        self._prepare_resume(state)
        return replace(
            job,
            attempt=state.attempts,
            known_artifact_ids=dict(state.sha_to_id),
            known_node_ids=dict(state.known_node_ids),
            completed_sha256=tuple(sorted(d.artifact.sha256 for d in state.done.values())),
            poisoned=dict(state.poisoned),
        )

    # ------------------------------------------------------------------ #
    def _run_attempt(self, job: WorkerJob, state: RootRun, deadline: float) -> _Attempt:
        parent, child = self._ctx.Pipe(duplex=False)
        proc = self._ctx.Process(
            target=self._target, args=(child, dumps(job)), daemon=True, name="malscope-worker"
        )
        attempt = _Attempt()
        with restricted_environ():  # SECBUG-04: the worker's env block is allowlisted
            proc.start()
        child.close()
        try:
            self._consume(parent, proc, attempt, state, deadline)
        finally:
            self._stop(proc)
            parent.close()
        return attempt

    def _consume(
        self, conn: Connection, proc: Any, attempt: _Attempt, state: RootRun, deadline: float
    ) -> None:
        limits = self.settings.limits
        while True:
            now = self._clock()
            if now >= deadline:
                self._on_root_timeout(proc, attempt, state)
                return
            wait = deadline - now
            if attempt.current is not None:
                art_deadline = attempt.current[2] + limits.artifact_timeout_s
                if now >= art_deadline:
                    self._on_watchdog(proc, attempt, state)
                    return
                wait = min(wait, art_deadline - now)
            if not conn.poll(max(0.0, min(wait, 1.0))):
                continue
            try:
                raw = conn.recv_bytes(maxlength=limits.max_ipc_message_bytes)
            except EOFError:
                self._on_crash(attempt, state)
                return
            except OSError:
                self._on_violation(proc, attempt, state, "message too large")
                return
            try:
                if self._handle(raw, attempt, state):
                    return
            except (_Violation, SerdeError) as exc:
                self._on_violation(proc, attempt, state, str(exc))
                return

    # ------------------------------------------------------------------ #
    def _handle(self, raw: bytes, attempt: _Attempt, state: RootRun) -> bool:  # noqa: C901
        """Process one event; return True when the attempt ends."""
        event = loads(WorkerEvent, raw, max_bytes=self.settings.limits.max_ipc_message_bytes)
        if event.protocol != PROTOCOL_VERSION:
            raise _Violation("protocol mismatch")
        if event.seq <= attempt.seq:
            raise _Violation("non-increasing sequence number")
        attempt.seq = event.seq
        if event.type is EventType.FATAL:
            state.fatal = for_log(event.message or "fatal")
            state.incomplete_reasons.append("worker_fatal")
            attempt.outcome = "fatal"
            self._poison_current(attempt, state, "worker_fatal")
            return True
        if not attempt.hello and event.type is EventType.LOG:
            # SECBUG-13: start-up diagnostics (rlimit/plugin problems) may precede
            # HELLO; they are kept (bounded, sanitised) instead of killing the
            # worker. Every other event still requires HELLO first.
            self._on_log(event, state)
            return False
        if not attempt.hello and event.type is not EventType.HELLO:
            raise _Violation("first event must be HELLO")
        if event.type is EventType.HELLO:
            self._on_hello(event, attempt, state)
        elif event.type is EventType.ARTIFACT_DISCOVERED:
            self._on_discovered(event, state)
        elif event.type is EventType.ARTIFACT_STARTED:
            self._on_started(event, attempt, state)
        elif event.type is EventType.ARTIFACT_DONE:
            self._on_done(event, attempt, state)
        elif event.type is EventType.LOG:
            self._on_log(event, state)
        elif event.type is EventType.FINISHED:
            state.root_sha256_end = event.root_sha256
            if (
                event.root_sha256 is not None
                and state.root_sha256_start is not None
                and event.root_sha256 != state.root_sha256_start
            ):
                state.integrity_error = True
            attempt.outcome = "dirty" if event.incomplete else "finished"
            if event.incomplete:
                state.incomplete_reasons.append("worker_dirty")
            return True
        return False

    def _on_hello(self, event: WorkerEvent, attempt: _Attempt, state: RootRun) -> None:
        if attempt.hello:
            raise _Violation("duplicate HELLO")
        attempt.hello = True
        if event.root_sha256 is None or not SHA256_RE.match(event.root_sha256):
            raise _Violation("HELLO without root sha256")
        if state.catalog is None:
            state.catalog = event.check_catalog
            state.dependency_versions = dict(event.dependency_versions)
            state.root_sha256_start = event.root_sha256
        else:
            if event.check_catalog != state.catalog:
                # SECBUG-14: a restarted worker may load a different catalog (a
                # plugin import failed under memory pressure, or check files
                # changed on disk between attempts). The first catalog stays
                # authoritative: unknown results are dropped and missing pairs
                # are synthesised as skipped by aggregate, so the run is
                # deterministic and fail-closed (incomplete) instead of aborting.
                state.incomplete_reasons.append("check_catalog_changed")
                state.warnings.append(f"check_catalog_changed:attempt{state.attempts}")
                _log.warning("check catalog changed between worker attempts")
            if event.root_sha256 != state.root_sha256_start:
                state.integrity_error = True

    def _on_discovered(self, event: WorkerEvent, state: RootRun) -> None:
        disc = event.discovered
        if disc is None:
            raise _Violation("ARTIFACT_DISCOVERED without payload")
        art, node = disc.artifact, disc.node
        if not ARTIFACT_ID_RE.match(art.id) or not NODE_ID_RE.match(node.node_id):
            raise _Violation("invalid id")
        if not SHA256_RE.match(art.sha256) or node.artifact_id != art.id:
            raise _Violation("inconsistent artifact")
        known = state.sha_to_id.get(art.sha256)
        if known is not None and known != art.id:
            raise _Violation("artifact id changed")
        state.sha_to_id[art.sha256] = art.id
        state.artifacts.setdefault(art.id, art)
        state.nodes[node.node_id] = node

    def _on_started(self, event: WorkerEvent, attempt: _Attempt, state: RootRun) -> None:
        if event.artifact_id is None or event.phase not in PHASES:
            raise _Violation("invalid ARTIFACT_STARTED")
        if event.artifact_id not in state.artifacts:
            raise _Violation("ARTIFACT_STARTED for unknown artifact")
        attempt.current = (event.artifact_id, event.phase, self._clock())

    def _on_done(self, event: WorkerEvent, attempt: _Attempt, state: RootRun) -> None:
        done = event.artifact_done
        if done is None or done.artifact.id not in state.artifacts:
            raise _Violation("invalid ARTIFACT_DONE")
        state.done.setdefault(done.artifact.id, done)
        for node in done.nodes:
            if not NODE_ID_RE.match(node.node_id):
                raise _Violation("invalid node id")
            state.nodes[node.node_id] = node
        attempt.current = None

    def _on_log(self, event: WorkerEvent, state: RootRun) -> None:
        level, _, message = (event.message or "").partition("|")
        message = for_log(message)
        if len(state.logs) < _MAX_LOGS:
            state.logs.append((level, message))
        numeric = logging.getLevelName(level.upper())
        _log.log(numeric if isinstance(numeric, int) else logging.WARNING, "worker: %s", message)
        if level == "warning" and message.startswith(("plugin_import_failed", "typedetect")):
            state.warnings.append(message)

    # ------------------------------------------------------------------ #
    def _poison_current(self, attempt: _Attempt, state: RootRun, reason: str) -> None:
        if attempt.current is None:
            return
        aid, phase, _ = attempt.current
        art = state.artifacts.get(aid)
        if art is not None:
            # Poison only escalates: a second kill on an already poisoned artifact
            # (e.g. the degraded re-run) skips it entirely ("all"), so a resume can
            # never re-enter a phase that already killed a worker.
            state.poisoned[art.sha256] = "all" if art.sha256 in state.poisoned else phase
        state.exhausted.setdefault(aid, f"{reason}:{phase}")
        state.incomplete_reasons.append(f"{reason}:{aid}:{phase}")

    def _on_root_timeout(self, proc: Any, attempt: _Attempt, state: RootRun) -> None:
        self._kill(proc)
        attempt.outcome = "root_timeout"
        state.incomplete_reasons.append("root_timeout")
        if attempt.current is not None:  # the artifact that ran out the clock (SECBUG-02)
            aid, phase, _ = attempt.current
            state.exhausted.setdefault(aid, f"root_timeout:{phase}")

    def _on_watchdog(self, proc: Any, attempt: _Attempt, state: RootRun) -> None:
        self._kill(proc)
        attempt.outcome = "watchdog"
        self._poison_current(attempt, state, "artifact_watchdog")
        _log.warning("artifact watchdog fired; worker killed")

    def _on_crash(self, attempt: _Attempt, state: RootRun) -> None:
        attempt.outcome = "crash"
        if attempt.current is None:
            state.incomplete_reasons.append("worker_crash")
        self._poison_current(attempt, state, "worker_crash")

    def _on_violation(self, proc: Any, attempt: _Attempt, state: RootRun, why: str) -> None:
        self._kill(proc)
        attempt.outcome = "violation"
        state.ipc_violation = True
        state.incomplete_reasons.append("ipc_violation")
        state.warnings.append(f"ipc_violation: {for_log(why)}")
        _log.warning("IPC violation, worker killed: %s", for_log(why))

    def _kill(self, proc: Any) -> None:
        if proc.is_alive():
            proc.terminate()
            proc.join(self.settings.kill_grace_s)
        if proc.is_alive():
            proc.kill()
            proc.join(self.settings.kill_grace_s)

    def _stop(self, proc: Any) -> None:
        proc.join(self.settings.kill_grace_s)
        self._kill(proc)
        with contextlib.suppress(ValueError):  # still running after SIGKILL
            proc.close()

    # ------------------------------------------------------------------ #
    @staticmethod
    def _prepare_resume(state: RootRun) -> None:
        """Derive stable node keys; forget children of parents without ``ARTIFACT_DONE``.

        Node keys are ``"<parent_node_id>#<index>"`` where ``index`` is the
        child's position under its parent. Only parents whose ``ARTIFACT_DONE``
        arrived have a complete child list (limit nodes travel in it); the
        children of other parents are re-discovered with fresh node ids.
        """
        node_art = {n.node_id: n.artifact_id for n in state.nodes.values()}
        by_parent: dict[str, list[ArtifactNode]] = {}
        keys: dict[str, str] = {}
        for node in state.nodes.values():
            if node.parent_node_id is None:
                keys["root"] = node.node_id
            else:
                by_parent.setdefault(node.parent_node_id, []).append(node)
        for parent, kids in by_parent.items():
            if node_art.get(parent) in state.done:
                kids.sort(key=lambda n: int(n.node_id.split("-", 1)[1]))
                keys.update({f"{parent}#{i}": kid.node_id for i, kid in enumerate(kids)})
            else:
                for kid in kids:
                    del state.nodes[kid.node_id]
        state.known_node_ids = keys

    @staticmethod
    def _drop_orphans(state: RootRun) -> None:
        """Drop nodes whose parent artifact was poisoned before/at extraction (12.4)."""
        blocked = {
            aid
            for sha, phase in state.poisoned.items()
            if phase in ("analyze", "extract", "all") and (aid := state.sha_to_id.get(sha))
        }
        if not blocked:
            return
        node_art = {n.node_id: n.artifact_id for n in state.nodes.values()}
        for node_id, node in list(state.nodes.items()):
            if node.parent_node_id is not None and node_art.get(node.parent_node_id) in blocked:
                del state.nodes[node_id]
        referenced = {n.artifact_id for n in state.nodes.values()}
        for aid, art in list(state.artifacts.items()):
            if art.parent_id is not None and aid not in referenced and aid not in state.done:
                del state.artifacts[aid]
