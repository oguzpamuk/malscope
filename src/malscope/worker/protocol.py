"""Worker <-> orchestrator message contracts (ADR-07, SEC-04).

Transport: ``multiprocessing`` spawn context, ``Pipe(duplex=False)``,
``send_bytes``/``recv_bytes`` carrying UTF-8 JSON produced by
:func:`malscope.core.serde.dumps`. Never ``send``/``recv`` (pickle).

Direction parent -> worker: one :class:`WorkerJob` as a spawn argument (JSON str).
Direction worker -> parent: a stream of :class:`WorkerEvent` messages, one per
completed unit, so a hard kill loses only the unit in progress (SEC-03).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum

from malscope.core.check import CheckMeta
from malscope.core.models import (
    IOC,
    Artifact,
    ArtifactNode,
    CheckResult,
    FindingDraft,
    LimitEvent,
)

__all__ = [
    "PROTOCOL_VERSION",
    "ArtifactDiscovered",
    "ArtifactDone",
    "DraftRecord",
    "EventType",
    "WorkerEvent",
    "WorkerJob",
]

PROTOCOL_VERSION = "malscope.ipc/1"


@dataclass(frozen=True, slots=True)
class WorkerJob:
    """Job description sent to a fresh worker. Contains no secrets (SEC-72).

    ``config_json`` is the check-visible config subset (``ScanSettings`` +
    ``Limits`` + enabled/disabled check globs); it never contains AI settings.
    """

    protocol: str
    run_id: str
    root_path: str
    root_display_name: str
    root_name_raw_b64: str
    temp_dir: str
    config_json: str
    allowed_plugins: tuple[str, ...] = ()
    #: Resume support (ADR-07): 1-based attempt number for this root.
    attempt: int = 1
    #: sha256 -> artifact id assigned by previous attempts (keeps ids stable).
    known_artifact_ids: dict[str, str] = field(default_factory=dict)
    #: Artifacts completed by a previous attempt: re-walk for children, do not re-check.
    completed_sha256: tuple[str, ...] = ()
    #: sha256 -> phase (``analyze``/``extract``/``checks``) in which a previous
    #: attempt was hard-killed; that phase and later ones are never retried.
    poisoned: dict[str, str] = field(default_factory=dict)
    #: Node key (``"root"`` or ``"<parent_node_id>#<child_index>"``) -> node id
    #: assigned by previous attempts, so node ids stay stable across resumes.
    known_node_ids: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class DraftRecord:
    """A finding draft tagged with its producer (pre-aggregation)."""

    check_id: str
    artifact_id: str
    draft: FindingDraft


@dataclass(frozen=True, slots=True)
class ArtifactDiscovered:
    """Sent as soon as a child is hashed, typed and queued (before its checks run).

    Lets the orchestrator synthesise ``skipped`` results for artifacts that
    were discovered but never finished (hard kill, dirty worker), so the
    counting invariant (FR-19) always holds.
    """

    artifact: Artifact
    node: ArtifactNode


@dataclass(frozen=True, slots=True)
class ArtifactDone:
    """All per-artifact output of the worker for one artifact."""

    artifact: Artifact
    nodes: tuple[ArtifactNode, ...]
    check_results: tuple[CheckResult, ...]
    drafts: tuple[DraftRecord, ...]
    limit_events: tuple[LimitEvent, ...] = ()
    iocs: tuple[IOC, ...] = ()
    #: JSON of ``ArtifactFeatures`` (installer, signed ...) for correlation checks.
    features_json: str = "{}"


class EventType(StrEnum):
    """Kinds of worker events."""

    HELLO = "hello"
    ARTIFACT_DISCOVERED = "artifact_discovered"
    ARTIFACT_STARTED = "artifact_started"
    ARTIFACT_DONE = "artifact_done"
    LOG = "log"
    FINISHED = "finished"
    FATAL = "fatal"


@dataclass(frozen=True, slots=True)
class WorkerEvent:
    """Envelope of every worker -> parent message (size-capped, schema-validated)."""

    protocol: str
    type: EventType
    seq: int
    #: ARTIFACT_STARTED: artifact and phase (``analyze``/``extract``/``checks``)
    #: now running; the orchestrator arms the per-artifact watchdog.
    artifact_id: str | None = None
    phase: str | None = None
    discovered: ArtifactDiscovered | None = None
    artifact_done: ArtifactDone | None = None
    message: str | None = None
    #: FINISHED only: True if the worker stopped early (dirty after a timeout).
    incomplete: bool = False
    #: HELLO only: metadata of every registered artifact check (sorted by id).
    check_catalog: tuple[CheckMeta, ...] = ()
    dependency_versions: dict[str, str | None] = field(default_factory=dict)
    #: HELLO: SHA256 of the root read by the worker; FINISHED: SHA256 at the end (FR-03).
    root_sha256: str | None = None
