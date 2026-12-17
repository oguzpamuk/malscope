"""Execution contexts handed to checks.

* :class:`CheckContext` - for ``scope=artifact`` checks; lives in the worker.
* :class:`CorrelationContext` - for ``scope=correlation`` (CMB) checks; lives in
  the orchestrator and sees findings only, never bytes.

Contexts are read-only views. The engine (WP-1) builds them; analyzers (WP-2)
populate the model cache; checks (WP-3/4) consume them.
"""

from __future__ import annotations

import hashlib
import logging
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from typing import Protocol, TypeVar

from malscope.core.enums import CheckScope, Severity
from malscope.core.errors import ModelUnavailable
from malscope.core.filetypes import FileType
from malscope.core.modelkeys import ModelKey
from malscope.core.models import (
    Artifact,
    ArtifactNode,
    ChildSummary,
    Evidence,
    FindingDraft,
    LimitEvent,
)
from malscope.safety.limits import Budget, Limits

__all__ = [
    "ArtifactFeatures",
    "ByteView",
    "CheckContext",
    "CorrelationContext",
    "ModelProvider",
    "PatternSource",
    "ProvisionalFinding",
    "ScanSettings",
]

T = TypeVar("T")


class ByteView:
    """Read-only, bounds-checked access to an artifact's bytes (worker only).

    Wraps a ``memoryview`` so slicing never copies more than requested.
    Every method clamps lengths to the available data (SEC-14).
    """

    __slots__ = ("_mv",)

    def __init__(self, data: bytes | bytearray | memoryview) -> None:
        self._mv = memoryview(data).toreadonly()

    def __len__(self) -> int:
        return self._mv.nbytes

    @property
    def size(self) -> int:
        """Total size in bytes."""
        return self._mv.nbytes

    def buffer(self) -> memoryview:
        """Return the read-only, zero-copy ``memoryview`` (parsers; ``struct.unpack_from``)."""
        return self._mv

    def read(self, offset: int, length: int) -> bytes:
        """Return at most ``length`` bytes from ``offset`` (empty if out of range)."""
        if offset < 0 or length <= 0 or offset >= self.size:
            return b""
        return self._mv[offset : offset + min(length, self.size - offset)].tobytes()

    def view(self, offset: int, length: int) -> ByteView:
        """Return a zero-copy sub-view, clamped to bounds."""
        start = max(0, min(offset, self.size))
        end = max(start, min(start + max(0, length), self.size))
        return ByteView(self._mv[start:end])

    def head(self, length: int) -> bytes:
        """Return the first ``length`` bytes."""
        return self.read(0, length)

    def tail(self, length: int) -> bytes:
        """Return the last ``length`` bytes."""
        return self.read(max(0, self.size - length), length)

    def find(self, needle: bytes, start: int = 0, end: int | None = None) -> int:
        """Return the first offset of ``needle`` in ``[start, end)`` or -1."""
        stop = self.size if end is None else min(end, self.size)
        return (
            self._mv[:stop].tobytes().find(needle, start)
            if stop - start < 1 << 22
            else _chunked_find(self, needle, start, stop)
        )

    def windows(
        self, size: int, overlap: int = 0, budget: Budget | None = None
    ) -> Iterator[tuple[int, bytes]]:
        """Yield ``(offset, chunk)`` windows; calls ``budget.check()`` per window (SEC-16)."""
        if size <= overlap:
            raise ValueError("window size must exceed overlap")
        pos = 0
        while pos < self.size:
            if budget is not None:
                budget.check()
            yield pos, self.read(pos, size)
            pos += size - overlap

    def sha256(self) -> str:
        """Return the SHA256 hex digest of the content."""
        return hashlib.sha256(self._mv).hexdigest()


def _chunked_find(bv: ByteView, needle: bytes, start: int, stop: int) -> int:
    window = 1 << 20
    overlap = max(len(needle) - 1, 0)
    pos = start
    while pos < stop:
        chunk = bv.read(pos, min(window, stop - pos))
        idx = chunk.find(needle)
        if idx >= 0:
            return pos + idx
        if pos + len(chunk) >= stop:
            break
        pos += len(chunk) - overlap
    return -1


class ModelProvider(Protocol):
    """Lazily produces parsed models for one artifact (implemented by WP-1 engine).

    Raises :class:`~malscope.core.errors.ModelUnavailable` (or subclasses) when
    the analyzer is missing a dependency or failed to parse.
    """

    def get(self, key: ModelKey[T]) -> T:
        """Return the model for ``key``, parsing it on first use."""
        ...


class PatternSource(Protocol):
    """Access to the vetted regex/keyword registry (``safety.regexes``, SEC-16)."""

    def search_text(self, pattern_id: str, text: str, budget: Budget) -> Iterator[tuple[int, str]]:
        """Yield ``(offset, match)`` for ``pattern_id`` over bounded windows of ``text``."""
        ...

    def keywords(self, list_id: str) -> frozenset[str]:
        """Return a named keyword list (e.g. ``LOLBINS``, ``EXEC_EXT``)."""
        ...


@dataclass(frozen=True, slots=True)
class ScanSettings:
    """Check-visible subset of the configuration (no secrets, no AI settings).

    Attributes:
        params: Per-check parameter overrides, ``{"PE-003": {"min_entropy": 7.2}}``.
        targeting_keywords: Organisation keywords (GEN-023); never logged raw.
        ioc_allowlist: Extra allowlisted domains (STR family).
        installer_allowlist: Hosts for SCR-005 negative logic.
        archive_passwords: Passwords tried for encrypted containers (FR-14).
        yara_rule_dirs: Resolved YARA directories (GEN-020).
        reference_time_utc: ISO-8601 time fixed at run start (PE-022, FR-21).
    """

    params: Mapping[str, Mapping[str, object]] = field(default_factory=dict)
    targeting_keywords: tuple[str, ...] = ()
    ioc_allowlist: tuple[str, ...] = ()
    installer_allowlist: tuple[str, ...] = ()
    archive_passwords: tuple[str, ...] = ("infected", "malware", "virus")
    yara_rule_dirs: tuple[str, ...] = ()
    reference_time_utc: str = "1970-01-01T00:00:00Z"


@dataclass(frozen=True, slots=True)
class ArtifactFeatures:
    """Shared, always-computed features (catalog section 2, shared features).

    Features are not checks and are computed even when related checks are
    disabled, so check order never changes results (FR-21).
    """

    installer: str | None = None
    signed: bool = False
    decoded_children_types: tuple[FileType, ...] = ()
    #: Types of the ancestors, nearest first (e.g. ``(ISO, ZIP)`` for a LNK in ISO in ZIP).
    ancestor_types: tuple[FileType, ...] = ()
    #: Number of archive/diskimage ancestors (ARC-007).
    container_depth: int = 0
    #: Analyzer name -> short, sample-free error text (feeds GEN-012).
    parse_errors: Mapping[str, str] = field(default_factory=dict)
    #: Limits enforced on this artifact (feeds GEN-022, SEC-17).
    limit_events: tuple[LimitEvent, ...] = ()
    #: False if no MVP type-specific check family covers the real type (GEN-021).
    type_pack_available: bool = True


@dataclass(slots=True)
class CheckContext:
    """Everything an artifact-scope check may read. Built by the engine per artifact.

    Attributes:
        artifact: Immutable artifact metadata (type, hashes, name, depth).
        node: First tree node of the artifact (path, extraction record).
        data: Bounded byte access. Prefer parsed models over raw bytes.
        features: Shared features (installer, signed ...).
        children: Direct children produced by the Extract stage.
        settings: Check-visible configuration.
        limits: Effective limits.
        budget: Per-root budget; call ``budget.check()`` inside long loops.
        patterns: Vetted regex/keyword registry.
        log: Logger; pass sample text only as ``%s`` args via ``for_log`` (SEC-52).
    """

    artifact: Artifact
    node: ArtifactNode
    data: ByteView
    features: ArtifactFeatures
    children: tuple[ChildSummary, ...]
    settings: ScanSettings
    limits: Limits
    budget: Budget
    patterns: PatternSource
    _models: ModelProvider
    check_id: str = ""
    log: logging.Logger = field(default_factory=lambda: logging.getLogger("malscope.check"))

    scope = CheckScope.ARTIFACT

    @property
    def real_type(self) -> FileType:
        """Real type of the artifact."""
        return self.artifact.real_type

    @property
    def display_name(self) -> str:
        """Display name (already sanitised for control characters)."""
        return self.artifact.name_display

    @property
    def claimed_extension(self) -> str | None:
        """Lower-cased last extension of the display name, with the dot."""
        return self.artifact.type_info.claimed_extension

    def model(self, key: ModelKey[T]) -> T:
        """Return a parsed model.

        Declare ``key`` in ``CheckSpec.models`` so the engine resolves it up
        front and maps failures to ``skipped``.

        Raises:
            ModelUnavailable: If not available (engine maps to ``skipped``).
        """
        return self._models.get(key)

    def try_model(self, key: ModelKey[T]) -> T | None:
        """Return a parsed model or ``None`` when unavailable (optional enrichment)."""
        try:
            return self._models.get(key)
        except ModelUnavailable:
            return None

    def param(self, name: str, default: T) -> T:
        """Return a per-check parameter override (``[checks.params."PE-003"]``) or ``default``.

        The override must have the same type as ``default``; otherwise the
        default is used (config validation reports the mismatch, FR-47).
        """
        value = self.settings.params.get(self.check_id, {}).get(name, default)
        if isinstance(default, float) and isinstance(value, int) and not isinstance(value, bool):
            return float(value)  # type: ignore[return-value]
        return value if isinstance(value, type(default)) else default


@dataclass(frozen=True, slots=True)
class ProvisionalFinding:
    """A merged finding before final id assignment (input of correlation checks).

    ``ref`` is ``"<check_id>@<artifact_id>"``; correlation checks cite it in
    ``Evidence(form=FINDING_REF, value=ref)`` and Aggregate rewrites it to ``F-xxxx``.
    """

    ref: str
    check_id: str
    artifact_id: str
    severity: Severity
    severity_base: Severity
    evidence: tuple[Evidence, ...]
    suppressed: bool = False


@dataclass(frozen=True, slots=True)
class CorrelationContext:
    """Read-only view for CMB checks (orchestrator side, no sample bytes).

    The engine evaluates correlation checks once per artifact, like any other
    check, so the counting invariant holds; chain-scope checks set
    ``root_only=True`` and receive the whole subtree through ``subtree``.
    """

    artifact: Artifact
    artifacts: Mapping[str, Artifact]
    tree: tuple[ArtifactNode, ...]
    findings: tuple[ProvisionalFinding, ...]
    settings: ScanSettings
    check_id: str = ""

    scope = CheckScope.CORRELATION

    @property
    def real_type(self) -> FileType:
        """Real type of the artifact under evaluation."""
        return self.artifact.real_type

    def subtree(self, artifact_id: str | None = None) -> frozenset[str]:
        """Return artifact ids of ``artifact_id`` (default: current) and all descendants."""
        start = artifact_id or self.artifact.id
        children: dict[str, set[str]] = {}
        node_art = {n.node_id: n.artifact_id for n in self.tree}
        for node in self.tree:
            if node.parent_node_id is not None:
                children.setdefault(node_art[node.parent_node_id], set()).add(node.artifact_id)
        seen: set[str] = set()
        stack = [start]
        while stack:
            current = stack.pop()
            if current in seen:
                continue
            seen.add(current)
            stack.extend(children.get(current, ()))
        return frozenset(seen)

    def active(
        self,
        check_id: str,
        *,
        artifact_ids: frozenset[str] | None = None,
        min_severity: Severity = Severity.INFO,
    ) -> tuple[ProvisionalFinding, ...]:
        """Return non-suppressed findings of ``check_id`` filtered by scope and severity."""
        return tuple(
            f
            for f in self.findings
            if f.check_id == check_id
            and not f.suppressed
            and (artifact_ids is None or f.artifact_id in artifact_ids)
            and f.severity.rank >= min_severity.rank
        )

    def cite(self, *findings: ProvisionalFinding) -> FindingDraft:
        """Build a draft whose evidence cites ``findings`` (``finding_ref``)."""
        from malscope.core.enums import EvidenceForm, EvidenceKind

        if not findings:
            raise ValueError("cite() needs at least one finding")
        return FindingDraft(
            evidence=tuple(
                Evidence(
                    form=EvidenceForm.FINDING_REF, value=f.ref, kind=EvidenceKind.STATIC_STRUCTURE
                )
                for f in findings
            )
        )
