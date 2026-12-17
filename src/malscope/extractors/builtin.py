"""Built-in extractor catalog (fixed module list, SEC-31) and a test helper."""

from __future__ import annotations

from malscope.analyzers.builtin import LocalModelProvider, make_artifact_for
from malscope.core.context import ByteView
from malscope.core.filetypes import FileType
from malscope.core.models import LimitEvent
from malscope.core.registry import load_attribute
from malscope.extractors.base import EXTRACTORS, ChildCandidate, ExtractInput, ExtractionIssue
from malscope.safety.limits import Budget, Limits

__all__ = ["EXTRACTOR_MODULES", "extract_all", "load_builtin_extractors"]

EXTRACTOR_MODULES: tuple[str, ...] = (
    "malscope.extractors.archives",
    "malscope.extractors.office",
    "malscope.extractors.binary",
    "malscope.extractors.textual",
)


def load_builtin_extractors() -> tuple[str, ...]:
    """Import every built-in extractor module (idempotent); returns registered names."""
    for module in EXTRACTOR_MODULES:
        load_attribute(module, "__name__")
    return EXTRACTORS.names()


def extract_all(
    data: bytes,
    *,
    name: str = "sample.bin",
    type_hint: FileType | None = None,
    limits: Limits | None = None,
    passwords: tuple[str, ...] = ("infected",),
    only: tuple[str, ...] = (),
) -> list[ChildCandidate | LimitEvent | ExtractionIssue]:
    """Detect the type and run every applicable extractor once (no recursion; tests)."""
    load_builtin_extractors()
    lim = limits or Limits()
    budget = Budget(lim)
    artifact = make_artifact_for(data, name, type_hint)
    provider = LocalModelProvider(artifact, data, lim, budget)
    inp = ExtractInput(artifact, ByteView(data), provider, lim, budget, passwords)
    out: list[ChildCandidate | LimitEvent | ExtractionIssue] = []
    for ext_name, spec in EXTRACTORS.items():
        if artifact.real_type in spec.applies_to and (not only or ext_name in only):
            out.extend(spec.fn(inp))
    return out
