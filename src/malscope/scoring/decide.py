"""Should the AI be called? (ADR-04, AIS §8.1, 05_ARCHITECTURE §13.2).

Rows are evaluated in order; the first match wins:

1. ``--offline``                          -> no, ``disabled`` / ``offline``
2. ``--no-ai``                            -> no, ``disabled`` / ``--no-ai``
2.5 ``--tlp red`` / ``[report] tlp = "red"`` -> no, ``disabled`` / ``tlp_red`` (SEC-60, A-7)
3. ``ai.enabled = false`` without ``--ai`` -> no, ``disabled`` / ``config``
4. no usable key (ADR-04)                 -> no, ``disabled`` / ``no_api_key`` (warning)
5. (``anthropic`` SDK missing: not a blocker; the stdlib transport is used, team rule 2)
6. highest counted severity < ``ai.min_severity`` -> no, ``skipped_low_severity``
7. circuit open                           -> no, ``unavailable`` / ``circuit_open``
8. otherwise                              -> call the AI

``--ai`` only disables row 3; the key requirement and TLP:RED always apply.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass

from malscope.config.schema import AIConfig
from malscope.core.enums import AIStatus, Severity
from malscope.core.models import Finding

__all__ = ["AIDecision", "AIFlags", "decide"]


@dataclass(frozen=True, slots=True)
class AIFlags:
    """CLI/env switches relevant for the decision (``--offline``, ``--no-ai``, ``--ai``)."""

    offline: bool = False
    no_ai: bool = False
    force_ai: bool = False

    def __post_init__(self) -> None:
        if self.no_ai and self.force_ai:
            raise ValueError("--ai and --no-ai are mutually exclusive")


@dataclass(frozen=True, slots=True)
class AIDecision:
    """Outcome of :func:`decide`; ``warn`` asks the console to show a warning (not silent)."""

    call: bool
    status: AIStatus
    reason: str | None
    warn: bool = False


def decide(
    cfg: AIConfig,
    flags: AIFlags,
    *,
    has_key: bool,
    findings: Iterable[Finding],
    circuit_open: bool = False,
    tlp: str = "amber",
) -> AIDecision:
    """Evaluate the decision table for one root."""
    if flags.offline:
        return AIDecision(False, AIStatus.DISABLED, "offline")
    if flags.no_ai:
        return AIDecision(False, AIStatus.DISABLED, "--no-ai")
    if tlp == "red":
        return AIDecision(False, AIStatus.DISABLED, "tlp_red")
    if not cfg.enabled and not flags.force_ai:
        return AIDecision(False, AIStatus.DISABLED, "config")
    if not has_key:
        return AIDecision(False, AIStatus.DISABLED, "no_api_key", warn=True)
    try:
        threshold = Severity(cfg.min_severity)
    except ValueError:
        threshold = Severity.LOW
    counted = [f for f in findings if f.counts]
    top = Severity.max_of(*(f.severity for f in counted))
    if not counted or top.rank < threshold.rank:
        return AIDecision(False, AIStatus.SKIPPED_LOW_SEVERITY, "min_severity")
    if circuit_open:
        return AIDecision(False, AIStatus.UNAVAILABLE, "circuit_open", warn=True)
    return AIDecision(True, AIStatus.OK, None)
