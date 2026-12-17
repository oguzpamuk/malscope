"""Test helpers that let check authors (WP-3/WP-4) work without the pipeline.

Example::

    ctx = make_check_context(FileType.PE_EXE, models={PE: my_pe_model})
    outcome = pe_rwx_section(ctx)
"""

from __future__ import annotations

import hashlib
from collections.abc import Iterator, Mapping
from typing import Any, TypeVar

from malscope.core.context import (
    ArtifactFeatures,
    ByteView,
    CheckContext,
    ScanSettings,
)
from malscope.core.enums import FindingConfidence
from malscope.core.errors import ModelUnavailable, ParseFailed
from malscope.core.filetypes import FileType
from malscope.core.modelkeys import ModelKey
from malscope.core.models import Artifact, ArtifactNode, ChildSummary, Hashes, TypeInfo
from malscope.safety.limits import Budget, Limits

__all__ = ["DictModelProvider", "NullPatternSource", "make_artifact", "make_check_context"]

T = TypeVar("T")


class DictModelProvider:
    """Model provider backed by a dict; missing keys raise ``ParseFailed``."""

    def __init__(
        self,
        models: Mapping[ModelKey[Any], Any] | None = None,
        failures: Mapping[ModelKey[Any], ModelUnavailable] | None = None,
    ) -> None:
        self._models = dict(models or {})
        self._failures = dict(failures or {})

    def get(self, key: ModelKey[T]) -> T:
        """Return the stored model or raise the configured failure."""
        if key in self._failures:
            raise self._failures[key]
        if key not in self._models:
            raise ParseFailed(key.name, "not provided in test")
        value = self._models[key]
        if not isinstance(value, key.type):
            raise TypeError(f"{key.name} model must be {key.type.__name__}")
        return value


class NullPatternSource:
    """Pattern source with no patterns (checks needing patterns inject a real one)."""

    def search_text(self, pattern_id: str, text: str, budget: Budget) -> Iterator[tuple[int, str]]:
        """Yield nothing."""
        return iter(())

    def keywords(self, list_id: str) -> frozenset[str]:
        """Return an empty set."""
        return frozenset()


def make_artifact(
    real_type: FileType,
    data: bytes = b"",
    *,
    name: str = "sample.bin",
    artifact_id: str = "A-0001",
    depth: int = 0,
    parent_id: str | None = None,
) -> Artifact:
    """Build an :class:`Artifact` with real hashes of ``data``."""
    ext = "." + name.rsplit(".", 1)[-1].lower() if "." in name else None
    return Artifact(
        id=artifact_id,
        hashes=Hashes(
            sha256=hashlib.sha256(data).hexdigest(),
            md5=hashlib.md5(data, usedforsecurity=False).hexdigest(),
            sha1=hashlib.sha1(data, usedforsecurity=False).hexdigest(),
        ),
        size=len(data),
        type_info=TypeInfo(
            real_type=real_type, confidence=FindingConfidence.HIGH, claimed_extension=ext
        ),
        name_display=name,
        depth=depth,
        parent_id=parent_id,
    )


def make_check_context(
    real_type: FileType,
    data: bytes = b"",
    *,
    name: str = "sample.bin",
    models: Mapping[ModelKey[Any], Any] | None = None,
    failures: Mapping[ModelKey[Any], ModelUnavailable] | None = None,
    features: ArtifactFeatures | None = None,
    children: tuple[ChildSummary, ...] = (),
    settings: ScanSettings | None = None,
    limits: Limits | None = None,
    check_id: str = "",
    patterns: Any = None,
) -> CheckContext:
    """Build a fully populated :class:`CheckContext` for unit tests."""
    art = make_artifact(real_type, data, name=name)
    lim = limits or Limits()
    return CheckContext(
        artifact=art,
        node=ArtifactNode(
            node_id="N-0001", artifact_id=art.id, parent_node_id=None, depth=0, path=name
        ),
        data=ByteView(data),
        features=features or ArtifactFeatures(),
        children=children,
        settings=settings or ScanSettings(),
        limits=lim,
        budget=Budget(lim),
        patterns=patterns or NullPatternSource(),
        _models=DictModelProvider(models, failures),
        check_id=check_id,
    )
