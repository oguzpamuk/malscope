"""Scoring entry contract between the pipeline (WP-1) and scoring (WP-5)."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import TYPE_CHECKING, Final, Protocol, TypeAlias

from malscope.core.models import Artifact, ArtifactNode, Finding, ScanStats, ScoringResult
from malscope.core.registry import NamedRegistry

if TYPE_CHECKING:
    from malscope.config.schema import MalscopeConfig

__all__ = [
    "DEFAULT_SCORER",
    "SCORERS",
    "SCORER_MODULES",
    "Scorer",
    "ScorerFactory",
    "ScoringInput",
]


@dataclass(frozen=True, slots=True)
class ScoringInput:
    """Everything stages 7-8 may use. Contains no bytes (AIS 3.1).

    ``findings`` includes suppressed findings; scorers must ignore those
    whose ``counts`` is False (ADR-02).
    """

    run_id: str
    root: Artifact
    artifacts: tuple[Artifact, ...]
    tree: tuple[ArtifactNode, ...]
    findings: tuple[Finding, ...]
    check_stats: ScanStats
    analysis_incomplete: bool
    incomplete_reasons: tuple[str, ...] = ()


class Scorer(Protocol):
    """Implemented by ``scoring.service.ScoringService`` (WP-5)."""

    def score(self, inp: ScoringInput) -> ScoringResult:
        """Compute deterministic + AI score and apply the final-score policy.

        Must never raise for AI problems (FR-35): failures become
        ``AIScoreResult.status`` values and a deterministic fallback.
        """
        ...


#: Builds a scorer from the effective config. Called by the orchestrator
#: *before* worker spawn so the factory can capture the API key from the
#: environment (SEC-72); the orchestrator scrubs the key variables afterwards.
ScorerFactory: TypeAlias = Callable[["MalscopeConfig"], Scorer]

#: Scorer factories by name. WP-5 registers ``SCORERS.add(DEFAULT_SCORER, factory)``
#: at import time of ``malscope.scoring.service``.
SCORERS: NamedRegistry[ScorerFactory] = NamedRegistry("scorer")
DEFAULT_SCORER: Final = "default"
#: Built-in modules the orchestrator imports to populate :data:`SCORERS`.
SCORER_MODULES: Final[tuple[str, ...]] = ("malscope.scoring.service",)
