"""Extractor plugin interface - implemented by WP-2.

Extractors yield child byte streams from a parent artifact (FR-11). The
pipeline (WP-1) owns hashing, dedup, depth/count limits and the artifact tree;
extractors only describe *where* a child came from and stream its bytes
through ``safety.bounded_io`` (SEC-11).
"""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass
from typing import Protocol

from malscope.core.context import ByteView, ModelProvider
from malscope.core.filetypes import FileType
from malscope.core.models import Artifact, ExtractionRecord, LimitEvent
from malscope.core.registry import NamedRegistry
from malscope.safety.limits import Budget, Limits

__all__ = [
    "EXTRACTORS",
    "ChildCandidate",
    "ExtractInput",
    "ExtractionIssue",
    "Extractor",
    "ExtractorSpec",
]


@dataclass(frozen=True, slots=True)
class ExtractInput:
    """Everything an extractor may read."""

    artifact: Artifact
    data: ByteView
    models: ModelProvider
    limits: Limits
    budget: Budget
    passwords: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class ChildCandidate:
    """A child produced by an extractor.

    Attributes:
        record: Provenance (extractor, location, decode chain, raw name).
        name_display: Sanitised display name (``safety.text.display_name``).
        data: Child content (already bounded); large children are spilled to
            the worker temp dir by the pipeline, not by the extractor.
        type_hint: Virtual type for pipeline-made text children
            (``cmdline``, ``html_script``, ``pdf_js``, ``vba_source``);
            ``None`` lets TypeDetect decide.
    """

    record: ExtractionRecord
    name_display: str
    data: bytes
    type_hint: FileType | None = None


@dataclass(frozen=True, slots=True)
class ExtractionIssue:
    """A structure the extractor could not read (CR-07, 05_ARCHITECTURE 17.2).

    Yielded instead of silently skipping a corrupt container or entry; the
    walker records ``parse_issue`` in the artifact's ``parse_errors`` (so
    GEN-012 reports it) and continues with the next item.
    """

    parse_issue: str


class Extractor(Protocol):
    """Produces children and limit events; must call ``budget.consume`` per chunk."""

    def __call__(
        self, inp: ExtractInput
    ) -> Iterator[ChildCandidate | LimitEvent | ExtractionIssue]:
        """Yield children, limit events when something was cut, and parse issues (CR-07)."""
        ...


@dataclass(frozen=True, slots=True)
class ExtractorSpec:
    """Registration record of an extractor."""

    name: str
    version: str
    applies_to: frozenset[FileType]
    fn: Extractor
    requires: tuple[str, ...] = ()


EXTRACTORS: NamedRegistry[ExtractorSpec] = NamedRegistry("extractor")
