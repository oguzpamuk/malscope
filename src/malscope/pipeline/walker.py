"""Recursive artifact walker (worker side; 05_ARCHITECTURE 4.2 and 9.3, FR-11..FR-15, SEC-13).

Per root, artifacts are processed breadth-first (stable ``A-xxxx`` ids)::

    ARTIFACT_STARTED(analyze)  -> pre-resolve models declared by runnable checks
    ARTIFACT_STARTED(extract)  -> run extractors; hash + typedetect + dedup children
    ARTIFACT_STARTED(checks)   -> features, then the check engine
    ARTIFACT_DONE

Limits live here, in one place (extractors keep no counters, SEC-13):

* depth: an artifact at ``max_depth`` is not extracted; if it has at least one
  child, that child is recorded as a ``not_analyzed`` node (``limit_reached``)
  together with ``LimitEvent(DEPTH)``;
* children per artifact, artifacts per root, total child bytes, entry size;
* duplicate SHA256 -> ``duplicate`` node, analysed once (FR-13);
* SHA256 equal to an ancestor -> ``cycle`` node, never re-queued.

Nodes without an artifact (limit/not analysed) carry ``artifact_id == ""``.

Resume (05_ARCHITECTURE 12.4): artifacts in ``completed_sha256`` are re-walked only
for children (no checks, no ``ARTIFACT_DONE``). Poisoned artifacts are never
extracted again and get a *degraded* re-run (SECBUG-02): ``analyze`` -> no
analyzer, model-free checks only (:class:`QuarantinedModels`); ``extract`` ->
models and checks, no extraction; ``checks``/``all`` -> every check
``skipped:timeout``. Ids are kept stable through ``known_artifact_ids`` and
``known_node_ids``.

This module never imports analyzers/extractors (RV-01); the worker passes
adapters (:class:`ExtractorSource`, analyzer bindings, a type detector).
"""

from __future__ import annotations

import contextlib
import time
from collections import deque
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from typing import Any, Final, Protocol, TypeVar

from malscope.core.context import ByteView, ModelProvider
from malscope.core.enums import FindingConfidence, LimitName, SkipReason
from malscope.core.errors import BudgetExceeded, ModelUnavailable
from malscope.core.filetypes import FileType
from malscope.core.ids import artifact_id as make_artifact_id
from malscope.core.ids import node_id as make_node_id
from malscope.core.modelkeys import ALL_MODEL_KEYS, SCRIPT, TEXT, ModelKey
from malscope.core.models import (
    Artifact,
    ArtifactNode,
    ChildSummary,
    ExtractionRecord,
    LimitEvent,
    TypeInfo,
)
from malscope.core.serde import dumps
from malscope.pipeline.engine import CheckEngine
from malscope.pipeline.features import compute_features
from malscope.pipeline.hashing import compute_hashes
from malscope.pipeline.models_provider import AnalyzerBinding, LazyModelProvider
from malscope.pipeline.outcomes import exception_detail, limit_event_for
from malscope.safety.limits import Budget, Limits
from malscope.safety.text import for_log
from malscope.worker.protocol import ArtifactDone

__all__ = [
    "PHASES",
    "EventEmitter",
    "ExtractorRun",
    "ExtractorSource",
    "QuarantinedModels",
    "ResumeState",
    "RootInput",
    "TypeDetectFn",
    "WalkResult",
    "Walker",
    "claimed_extension",
    "fallback_detect",
]

PHASES: Final = ("analyze", "extract", "checks")
T = TypeVar("T")
ROOT_NODE_KEY: Final = "root"

TypeDetectFn = Callable[[ByteView, str, FileType | None, Budget], TypeInfo]
#: ``(extractor name, thunk returning an iterator of ChildCandidate | LimitEvent)``.
ExtractorRun = tuple[str, Callable[[], Iterable[object]]]


class ExtractorSource(Protocol):
    """Supplies the extractors applicable to an artifact (worker adapter over EXTRACTORS)."""

    def for_artifact(
        self, artifact: Artifact, data: ByteView, models: ModelProvider
    ) -> Sequence[ExtractorRun]:
        """Return ``(name, thunk)`` pairs in deterministic (name) order."""
        ...


class EventEmitter(Protocol):
    """Receives walker events (the worker turns them into IPC messages)."""

    def discovered(self, artifact: Artifact, node: ArtifactNode) -> None:
        """A node (new, duplicate or cycle) was added to the tree."""
        ...

    def started(self, artifact_id: str, phase: str) -> None:
        """A watchdog-guarded phase starts."""
        ...

    def done(self, done: ArtifactDone) -> None:
        """All output for one artifact."""
        ...


@dataclass(frozen=True, slots=True)
class ResumeState:
    """Resume information from previous attempts (``WorkerJob`` fields)."""

    known_artifact_ids: Mapping[str, str] = field(default_factory=dict)
    known_node_ids: Mapping[str, str] = field(default_factory=dict)
    completed_sha256: frozenset[str] = frozenset()
    poisoned: Mapping[str, str] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class RootInput:
    """The root sample as read by intake."""

    view: ByteView
    display_name: str
    truncated: bool = False
    declared_size: int | None = None


@dataclass(frozen=True, slots=True)
class WalkResult:
    """Summary of a walk."""

    dirty: bool
    processed: int


def claimed_extension(name: str) -> str | None:
    """Lower-cased last extension of a display name (``.pdf``) or ``None``."""
    base = name.rsplit("/", 1)[-1].rsplit("\\", 1)[-1]
    if "." not in base.strip("."):
        return None
    ext = "." + base.rsplit(".", 1)[-1].lower()
    return ext if 1 < len(ext) <= 32 else None


def fallback_detect(
    data: ByteView, display_name: str, type_hint: FileType | None, budget: Budget
) -> TypeInfo:
    """Type detector used when WP-2's ``typedetect`` is unavailable."""
    del data, budget
    return TypeInfo(
        real_type=type_hint or FileType.UNKNOWN,
        confidence=FindingConfidence.LOW,
        claimed_extension=claimed_extension(display_name),
        reasons=("typedetect_unavailable",),
    )


class _QuarantinedModel(ModelUnavailable):
    """A model of an artifact whose analysis was killed by the watchdog."""

    skip_reason = SkipReason.TIMEOUT


class QuarantinedModels:
    """Model provider for an analyze-poisoned artifact: every model is unavailable.

    Checks that need a model are reported ``skipped:timeout`` ("artifact
    watchdog"); model-free checks still run on the raw bytes (SECBUG-02).
    """

    def get(self, key: ModelKey[T]) -> T:
        """Always raise; the analyzer that hung must not run again."""
        raise _QuarantinedModel(key.name, "artifact watchdog")


class _Ids:
    """Stable id allocation: reuse known ids, else next free index."""

    def __init__(self, known: Mapping[str, str], make: Callable[[int], str]) -> None:
        self._known = dict(known)
        self._make = make
        used = [int(v.split("-", 1)[1]) for v in self._known.values()]
        self._next = max(used, default=0) + 1

    def get(self, key: str) -> str:
        found = self._known.get(key)
        if found is not None:
            return found
        value = self._make(self._next)
        self._next += 1
        self._known[key] = value
        return value


@dataclass(slots=True)
class _Item:
    artifact: Artifact
    node: ArtifactNode
    view: ByteView
    ancestor_shas: frozenset[str]
    ancestor_types: tuple[FileType, ...]
    limit_events: list[LimitEvent] = field(default_factory=list)


@dataclass(slots=True)
class _ExtractState:
    children: list[ChildSummary] = field(default_factory=list)
    extra_nodes: list[ArtifactNode] = field(default_factory=list)
    errors: dict[str, str] = field(default_factory=dict)
    index: int = 0
    stop: bool = False


class Walker:
    """Breadth-first walk over one root.

    Args:
        engine: Check engine.
        detect: Type detector.
        extractors: Extractor source.
        analyzers: Analyzer bindings by model name.
        limits: Effective limits.
        budget: Per-root budget.
        emitter: Event sink.
        resume: Resume state.
        type_pack_families: Families with type-specific MVP checks (GEN-021).
    """

    def __init__(
        self,
        *,
        engine: CheckEngine,
        detect: TypeDetectFn,
        extractors: ExtractorSource,
        analyzers: Mapping[str, AnalyzerBinding],
        limits: Limits,
        budget: Budget,
        emitter: EventEmitter,
        resume: ResumeState | None = None,
        type_pack_families: frozenset[str] = frozenset(),
    ) -> None:
        self.engine = engine
        self.detect = detect
        self.extractors = extractors
        self.analyzers = analyzers
        self.limits = limits
        self.budget = budget
        self.emitter = emitter
        self.resume = resume or ResumeState()
        self.type_pack_families = type_pack_families
        self._artifact_ids = _Ids(self.resume.known_artifact_ids, make_artifact_id)
        self._node_ids = _Ids(self.resume.known_node_ids, make_node_id)
        self._seen: dict[str, str] = {}
        self._known_artifacts: dict[str, Artifact] = {}
        self._queue: deque[_Item] = deque()
        self._child_bytes = 0
        self._extraction_stopped: LimitName | None = None

    # ------------------------------------------------------------------ #
    def run(self, root: RootInput) -> WalkResult:
        """Walk the tree under ``root`` and emit events; returns early if dirty."""
        item = self._make_root(root)
        processed = 0
        self._queue.append(item)
        while self._queue:
            current = self._queue.popleft()
            dirty = self._process(current)
            processed += 1
            if dirty:
                return WalkResult(dirty=True, processed=processed)
        return WalkResult(dirty=False, processed=processed)

    def _detect(self, view: ByteView, name: str, hint: FileType | None) -> TypeInfo:
        try:
            info = self.detect(view, name, hint, self.budget)
        except BudgetExceeded:
            raise
        except Exception as exc:
            return TypeInfo(
                real_type=hint or FileType.UNKNOWN,
                confidence=FindingConfidence.LOW,
                claimed_extension=claimed_extension(name),
                reasons=(f"typedetect_error:{type(exc).__name__}",),
            )
        result: object = info
        if not isinstance(result, TypeInfo):
            return fallback_detect(view, name, hint, self.budget)
        return result

    def _make_root(self, root: RootInput) -> _Item:
        hashes = compute_hashes(root.view, self.budget)
        self.budget.add_artifact()
        aid = self._artifact_ids.get(hashes.sha256)
        artifact = Artifact(
            id=aid,
            hashes=hashes,
            size=root.view.size,
            type_info=self._detect(root.view, root.display_name, None),
            name_display=root.display_name,
            depth=0,
            declared_size=root.declared_size,
            truncated=root.truncated,
        )
        node = ArtifactNode(
            node_id=self._node_ids.get(ROOT_NODE_KEY),
            artifact_id=aid,
            parent_node_id=None,
            depth=0,
            path=root.display_name,
        )
        self._seen[hashes.sha256] = aid
        self._known_artifacts[aid] = artifact
        self.emitter.discovered(artifact, node)
        item = _Item(artifact, node, root.view, frozenset({hashes.sha256}), ())
        if root.truncated:
            item.limit_events.append(
                LimitEvent(
                    limit=LimitName.ROOT_SIZE,
                    threshold=self.limits.max_root_size,
                    observed=root.declared_size or root.view.size,
                    artifact_id=aid,
                    detail="root truncated",
                )
            )
        return item

    # ------------------------------------------------------------------ #
    def _process(self, item: _Item) -> bool:
        art = item.artifact
        sha = art.sha256
        poisoned = self.resume.poisoned.get(sha)
        completed = sha in self.resume.completed_sha256
        provider = LazyModelProvider(art, item.view, self.analyzers, self.limits, self.budget)
        models: ModelProvider = provider
        if poisoned == "analyze":
            # Degraded re-run (SECBUG-02): the analyzer that hung is never called
            # again, but model-free checks (strings, signatures, YARA ...) still
            # run, so padding cannot erase every finding of the artifact.
            models = QuarantinedModels()
        if not completed and poisoned in (None, "extract") and not self._exhausted():
            self.emitter.started(art.id, "analyze")
            provider.preload(self._models_to_preload(art))
        node = item.node
        state = _ExtractState()
        if poisoned in ("analyze", "extract", "all"):
            node = replace(node, not_analyzed_reason=SkipReason.TIMEOUT)
        elif self._extraction_stopped is None:
            self.emitter.started(art.id, "extract")
            self._extract(item, provider, state)
        if completed:
            return False
        self.emitter.started(art.id, "checks")
        deadline = time.monotonic() + self._check_phase_budget()
        limit_events = [*item.limit_events, *provider.limit_events]
        features = compute_features(
            artifact=art,
            data=item.view,
            models=models,
            children=state.children,
            ancestor_types=item.ancestor_types,
            parse_errors={**provider.parse_errors, **state.errors},
            limit_events=limit_events,
            type_pack_families=self.type_pack_families,
        )
        run = self.engine.run_artifact(
            artifact=art,
            node=node,
            data=item.view,
            features=features,
            children=tuple(state.children),
            models=models,
            # analyze/extract-poisoned artifacts get a degraded re-run; a kill in
            # the checks phase (or a second kill: "all") skips every check.
            poisoned=poisoned in ("checks", "all"),
            deadline=deadline,
        )
        self.emitter.done(
            ArtifactDone(
                artifact=art,
                nodes=(node, *state.extra_nodes),
                check_results=run.results,
                drafts=run.drafts,
                limit_events=(*limit_events, *run.limit_events),
                features_json=dumps(features),
            )
        )
        return run.dirty

    def _models_to_preload(self, art: Artifact) -> tuple[ModelKey[Any], ...]:
        """Models declared by runnable checks plus the type's primary model(s) (BUG-07).

        Many checks resolve their model lazily (``cm.require(ctx, OLE)``), so a
        parse failure used to surface only *after* GEN-012 had run and never
        reached ``features.parse_errors``. Every structural analyzer that
        handles the artifact's real type (OLE for ``ole_office``, ARCHIVE for
        ``zip`` ...) is therefore resolved in the analyze phase; the generic
        TEXT/SCRIPT views stay lazy.
        """
        keys: dict[str, ModelKey[Any]] = {k.name: k for k in self.engine.required_models(art)}
        for key in ALL_MODEL_KEYS:
            if key.name in keys or key.name in (TEXT.name, SCRIPT.name):
                continue
            binding = self.analyzers.get(key.name)
            if binding is not None and art.real_type in binding.applies_to:
                keys[key.name] = key
        return tuple(keys.values())

    def _check_phase_budget(self) -> float:
        """Seconds the checks phase may use before it stops starting checks (SECBUG-02).

        Leaves room for one check (``check_timeout_s``) plus a second before the
        per-artifact watchdog (``artifact_timeout_s``) fires, capped at half the
        watchdog for very small timeouts: partial results are delivered instead
        of being lost with a killed worker.
        """
        total = float(self.limits.artifact_timeout_s)
        margin = min(self.limits.check_timeout_s + 1.0, total / 2)
        return total - margin

    def _exhausted(self) -> bool:
        return self.budget.remaining_s <= 0

    # ------------------------------------------------------------------ #
    def _extract(self, item: _Item, provider: LazyModelProvider, state: _ExtractState) -> None:
        try:
            runs = self.extractors.for_artifact(item.artifact, item.view, provider)
        except Exception as exc:
            state.errors["extractor"] = exception_detail(exc)
            return
        for name, thunk in runs:
            if state.stop or self._extraction_stopped is not None:
                break
            self._run_extractor(item, provider, state, name, thunk)

    def _run_extractor(
        self,
        item: _Item,
        provider: LazyModelProvider,
        state: _ExtractState,
        name: str,
        thunk: Callable[[], Iterable[object]],
    ) -> None:
        iterator: Any = None
        try:
            iterator = iter(thunk())
            for produced in iterator:
                self.budget.check()
                if isinstance(produced, LimitEvent):
                    item.limit_events.append(
                        produced
                        if produced.artifact_id
                        else replace(produced, artifact_id=item.artifact.id)
                    )
                    continue
                issue = getattr(produced, "parse_issue", None)
                if isinstance(issue, str):
                    self._record_issue(state, name, issue)
                    continue
                if not self._accept(item, state, name, produced):
                    break
        except BudgetExceeded as exc:
            item.limit_events.append(
                limit_event_for(exc.limit, self.limits, item.artifact.id, f"extractor {name}")
            )
            if exc.limit in (
                LimitName.ROOT_TIMEOUT,
                LimitName.TOTAL_UNPACKED_BYTES,
                LimitName.ARTIFACTS_PER_ROOT,
            ):
                self._extraction_stopped = exc.limit
        except ModelUnavailable:
            pass  # the provider already recorded parse errors / limit events
        except Exception as exc:
            state.errors[f"extractor:{name}"] = exception_detail(exc)
        finally:
            close = getattr(iterator, "close", None)
            if callable(close):
                with contextlib.suppress(Exception):  # best-effort generator cleanup
                    close()
        del provider

    @staticmethod
    def _record_issue(state: _ExtractState, extractor: str, issue: str) -> None:
        """Keep an extractor parse issue (CR-07) for ``features.parse_errors`` / GEN-012."""
        key = f"extractor:{extractor}"
        previous = state.errors.get(key)
        if previous is None:
            state.errors[key] = issue[:200]
        elif issue not in previous and len(previous) < 400:
            state.errors[key] = f"{previous}; {issue}"[:400]

    def _limit(self, item: _Item, limit: LimitName, detail: str) -> None:
        item.limit_events.append(limit_event_for(limit, self.limits, item.artifact.id, detail))

    def _not_analyzed(
        self,
        item: _Item,
        state: _ExtractState,
        record: ExtractionRecord,
        name: str,
        reason: SkipReason,
    ) -> None:
        state.extra_nodes.append(
            ArtifactNode(
                node_id=self._node_ids.get(f"{item.node.node_id}#{state.index}"),
                artifact_id="",
                parent_node_id=item.node.node_id,
                depth=item.node.depth + 1,
                path=f"{item.node.path} > {name}",
                extraction=record,
                not_analyzed_reason=reason,
            )
        )

    def _accept(self, item: _Item, state: _ExtractState, extractor: str, child: object) -> bool:
        """Handle one candidate; return False to stop this artifact's extraction."""
        record = getattr(child, "record", None)
        data = getattr(child, "data", None)
        name = getattr(child, "name_display", None)
        hint = getattr(child, "type_hint", None)
        if not isinstance(record, ExtractionRecord) or not isinstance(data, (bytes, bytearray)):
            state.errors[f"extractor:{extractor}"] = "invalid child candidate"
            return False
        label = for_log(name if isinstance(name, str) else "?", 255)
        hint_type = hint if isinstance(hint, FileType) else None
        try:
            return self._accept_valid(item, state, record, bytes(data), label, hint_type)
        finally:
            state.index += 1

    def _accept_valid(
        self,
        item: _Item,
        state: _ExtractState,
        record: ExtractionRecord,
        data: bytes,
        name: str,
        hint: FileType | None,
    ) -> bool:
        limits = self.limits
        depth = item.node.depth + 1
        if depth > limits.max_depth:
            self._not_analyzed(item, state, record, name, SkipReason.LIMIT_REACHED)
            self._limit(item, LimitName.DEPTH, f"depth {depth}")
            return False
        if state.index >= limits.max_children_per_artifact:
            self._limit(item, LimitName.CHILDREN_PER_ARTIFACT, f">{state.index}")
            return False
        if len(data) > limits.max_entry_size:
            self._not_analyzed(item, state, record, name, SkipReason.LIMIT_REACHED)
            self._limit(item, LimitName.ENTRY_SIZE, f"{len(data)} bytes")
            return True
        if self._child_bytes + len(data) > limits.max_total_unpacked_bytes:
            self._not_analyzed(item, state, record, name, SkipReason.LIMIT_REACHED)
            self._limit(item, LimitName.TOTAL_UNPACKED_BYTES, "child bytes")
            self._extraction_stopped = LimitName.TOTAL_UNPACKED_BYTES
            return False
        view = ByteView(data)
        hashes = compute_hashes(view, self.budget)
        sha = hashes.sha256
        node_key = f"{item.node.node_id}#{state.index}"
        path = f"{item.node.path} > {name}"
        known = self._seen.get(sha)
        if known is not None:
            cycle = sha in item.ancestor_shas
            node = ArtifactNode(
                node_id=self._node_ids.get(node_key),
                artifact_id=known,
                parent_node_id=item.node.node_id,
                depth=depth,
                path=path,
                extraction=record,
                duplicate=True,
                cycle=cycle,
            )
            self._emit_existing(known, node)
            if not cycle:
                self._add_child_summary(state, known, sha, record, name, len(data))
            return True
        try:
            self.budget.add_artifact()
        except BudgetExceeded:
            self._not_analyzed(item, state, record, name, SkipReason.LIMIT_REACHED)
            self._limit(item, LimitName.ARTIFACTS_PER_ROOT, "artifact budget")
            self._extraction_stopped = LimitName.ARTIFACTS_PER_ROOT
            return False
        self._child_bytes += len(data)
        aid = self._artifact_ids.get(sha)
        info = self._detect(view, name, hint)
        artifact = Artifact(
            id=aid,
            hashes=hashes,
            size=len(data),
            type_info=info,
            name_display=name,
            depth=depth,
            parent_id=item.artifact.id,
            extraction=record,
        )
        node = ArtifactNode(
            node_id=self._node_ids.get(node_key),
            artifact_id=aid,
            parent_node_id=item.node.node_id,
            depth=depth,
            path=path,
            extraction=record,
        )
        self._seen[sha] = aid
        self._known_artifacts[aid] = artifact
        self.emitter.discovered(artifact, node)
        state.children.append(ChildSummary(aid, sha, info.real_type, len(data), name, record))
        self._queue.append(
            _Item(
                artifact,
                node,
                view,
                item.ancestor_shas | {sha},
                (item.artifact.real_type, *item.ancestor_types),
            )
        )
        return True

    def _emit_existing(self, aid: str, node: ArtifactNode) -> None:
        artifact = self._known_artifacts.get(aid)
        if artifact is not None:
            self.emitter.discovered(artifact, node)

    def _add_child_summary(
        self,
        state: _ExtractState,
        aid: str,
        sha: str,
        record: ExtractionRecord,
        name: str,
        size: int,
    ) -> None:
        artifact = self._known_artifacts.get(aid)
        real_type = artifact.real_type if artifact is not None else FileType.UNKNOWN
        state.children.append(ChildSummary(aid, sha, real_type, size, name, record))
