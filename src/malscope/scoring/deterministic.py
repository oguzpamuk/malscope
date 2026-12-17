"""Deterministic risk score ``det-v1.1.0`` (PRD FR-29/30, AIS §7, ADR-03/17/18/19/20).

The score is always computed, from *all* counted findings (no payload budget),
and every point is explained by one :class:`~malscope.core.models.Contribution`
row (NFR-13). Same input -> same output, independent of finding order.

Algorithm (AIS §7.1 with the ADR deltas from 05_ARCHITECTURE §13.3):

1. ``base`` from config ``check_points`` -> ``CheckSpec.score_points`` ->
   ``weights.toml [rules][rule_ref]`` -> ``[severity_default]`` (ADR-18).
   ``rule_ref``/``score_points`` bases are capped by the finding's severity
   (``[severity_cap]``: an un-raised medium/low finding never gets high points,
   ANL-04/S3).
2. ``factor = evidence_factor[kind] * confidence_factor[confidence]`` where the
   confidence factor applies only when a check set the confidence explicitly;
   a confidence derived from the evidence kind is not counted twice
   (ANL-01/S1). Negative bases (trust signals) are not scaled; ``info`` gives 0.
3. Within one ``(category, dedup group)`` only the highest-scoring finding
   counts (ties: higher severity, then lowest finding id; ANL-17/S5); the
   others get 0 and a ``dedup`` note.
4. If a counted critical exists, negative points are zeroed (CL §11.3 rule 3).
5. Category sums are clamped to their caps; the total is rounded half-up
   and clamped to 0..100; a counted critical lifts the score to the floor (70),
   a counted high to the high floor (20, ANL-05/S4).
6. A visibility gap (``encrypted`` skips or a CMB-010 finding) turns a
   ``likely_benign`` band into ``inconclusive`` (AIS §7.1 step 8, ANL-10).
"""

from __future__ import annotations

import math
import tomllib
from collections import defaultdict
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path
from typing import Any, Final

from malscope.core.enums import (
    EvidenceKind,
    FindingConfidence,
    RiskLevel,
    ScoreCategory,
    ScoreConfidence,
    Severity,
    SkipReason,
    Verdict,
)
from malscope.core.errors import ConfigError
from malscope.core.models import CategoryScore, Contribution, Finding, ScanStats, ScoreResult

__all__ = [
    "DETERMINISTIC_VERSION",
    "DeterministicScorer",
    "Weights",
    "band_verdict",
    "load_weights",
    "round_half_up",
]

DETERMINISTIC_VERSION: Final = "det-v1.1.0"
#: Correlation check signalling low visibility (catalog CMB-010).
LOW_VISIBILITY_CHECK: Final = "CMB-010"
#: Coverage below this ratio lowers confidence and triggers a console warning (FR-19).
COVERAGE_WARNING_RATIO: Final = 0.90
_STRONG_KINDS: Final = frozenset(
    {EvidenceKind.DECODED_STRING, EvidenceKind.STATIC_STRUCTURE, EvidenceKind.STATIC_CODE}
)
_VISIBILITY_SKIPS: Final = frozenset({SkipReason.PARSE_FAILED.value, SkipReason.ENCRYPTED.value})


def round_half_up(value: float) -> int:
    """Round to the nearest integer, halves away from zero (stable, not banker's)."""
    return math.floor(abs(value) + 0.5) * (1 if value >= 0 else -1)


def band_verdict(score: int) -> Verdict:
    """Default verdict of a score band (AIS §5.3)."""
    if score >= 70:
        return Verdict.MALICIOUS
    if score >= 20:
        return Verdict.SUSPICIOUS
    return Verdict.LIKELY_BENIGN


@dataclass(frozen=True, slots=True)
class Weights:
    """Parsed ``weights.toml`` (strictly validated)."""

    version: str
    calibrated: bool
    severity_default: Mapping[Severity, float]
    evidence_factor: Mapping[EvidenceKind, float]
    confidence_factor: Mapping[FindingConfidence, float]
    categories: Mapping[ScoreCategory, tuple[int, int]]
    rules: Mapping[str, float] = field(default_factory=dict)
    #: Max base of a ``rule_ref``/``score_points`` source per severity (ANL-04).
    severity_cap: Mapping[Severity, float] = field(default_factory=dict)
    #: Floor applied when a counted high finding exists (ANL-05); 0 = off.
    high_floor: int = 0

    @classmethod
    def from_mapping(cls, doc: Mapping[str, Any]) -> Weights:
        """Build weights from a TOML document.

        Raises:
            ConfigError: On unknown keys, missing entries or wrong types.
        """
        allowed = {
            "version",
            "calibrated",
            "severity_default",
            "evidence_factor",
            "confidence_factor",
            "categories",
            "rules",
            "severity_cap",
            "floors",
        }
        unknown = set(doc) - allowed
        if unknown:
            raise ConfigError(f"weights: unknown keys {sorted(unknown)}")
        try:
            categories: dict[ScoreCategory, tuple[int, int]] = {}
            for cat in ScoreCategory:
                lo, hi = doc["categories"][cat.value]
                if int(lo) > int(hi):
                    raise ConfigError(f"weights: category {cat.value} min > max")
                categories[cat] = (int(lo), int(hi))
            return cls(
                version=str(doc.get("version", DETERMINISTIC_VERSION)),
                calibrated=bool(doc.get("calibrated", False)),
                severity_default={s: float(doc["severity_default"][s.value]) for s in Severity},
                evidence_factor={k: float(doc["evidence_factor"][k.value]) for k in EvidenceKind},
                confidence_factor={
                    c: float(doc["confidence_factor"][c.value]) for c in FindingConfidence
                },
                categories=categories,
                rules={str(k): float(v) for k, v in dict(doc.get("rules", {})).items()},
                severity_cap={
                    Severity(str(k)): float(v) for k, v in dict(doc.get("severity_cap", {})).items()
                },
                high_floor=int(dict(doc.get("floors", {})).get("high", 0)),
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise ConfigError(f"weights: invalid document ({type(exc).__name__}: {exc})") from exc


def load_weights(path: str | Path | None = None) -> Weights:
    """Load the packaged ``weights.toml`` or an override file (``scoring.weights_file``)."""
    if path is None:
        text = resources.files("malscope.scoring").joinpath("weights.toml").read_text("utf-8")
    else:
        text = Path(path).read_text("utf-8")
    try:
        doc = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"weights: invalid TOML ({exc})") from exc
    return Weights.from_mapping(doc)


@dataclass(slots=True)
class _Row:
    finding: Finding
    base: float
    base_source: str
    factor: float
    points: float
    note: str | None = None
    evidence_factor: float | None = None
    confidence_factor: float | None = None


class DeterministicScorer:
    """Rule-based scorer; see the module docstring for the algorithm."""

    def __init__(
        self,
        weights: Weights | None = None,
        *,
        check_points: Mapping[str, float] | None = None,
        spec_points: Mapping[str, float] | None = None,
        critical_floor: int = 70,
    ) -> None:
        """Create a scorer.

        Args:
            weights: Parsed weights (default: packaged ``weights.toml``).
            check_points: Config ``scoring.check_points`` overrides (ADR-18 source 1).
            spec_points: ``CheckSpec.score_points`` by check id (ADR-18 source 2).
            critical_floor: Floor applied when a counted critical finding exists.
        """
        self.weights = weights or load_weights()
        self.check_points = dict(check_points or {})
        self.spec_points = dict(spec_points or {})
        self.critical_floor = critical_floor

    # ------------------------------------------------------------------ #
    def _base(self, f: Finding) -> tuple[float, str]:
        if f.check_id in self.check_points:
            return float(self.check_points[f.check_id]), "config"
        if f.check_id in self.spec_points:
            return self._capped(f, float(self.spec_points[f.check_id])), "check_metadata"
        if f.rule_ref is not None and f.rule_ref in self.weights.rules:
            return self._capped(f, float(self.weights.rules[f.rule_ref])), "rule_ref"
        return float(self.weights.severity_default[f.severity]), "severity_default"

    def _capped(self, f: Finding, base: float) -> float:
        """Cap a positive rule/metadata base by the finding severity (ANL-04, S3)."""
        cap = self.weights.severity_cap.get(f.severity)
        if cap is None or base <= cap:
            return base
        return cap

    def _row(self, f: Finding) -> _Row:
        base, source = self._base(f)
        if f.severity is Severity.INFO:
            return _Row(f, base, source, 0.0, 0.0, "info")
        if base < 0:
            return _Row(f, base, source, 1.0, base, "trust signal: factor not applied")
        ev_factor = self.weights.evidence_factor[f.evidence_kind]
        conf_factor = (
            self.weights.confidence_factor[f.confidence]
            if f.confidence_source == "explicit"
            else 1.0
        )
        factor = round(ev_factor * conf_factor, 4)
        return _Row(f, base, source, factor, round(base * factor, 4), None, ev_factor, conf_factor)

    @staticmethod
    def _dedup(rows: list[_Row]) -> None:
        groups: dict[tuple[ScoreCategory, str], list[_Row]] = defaultdict(list)
        for row in rows:
            if row.note == "info":
                continue
            key = (row.finding.score_category, row.finding.dedup_key or row.finding.check_id)
            groups[key].append(row)
        for (_, group_name), members in groups.items():
            if len(members) < 2:
                continue
            winner = max(
                members,
                key=lambda r: (r.points, r.finding.severity.rank, _neg_id(r.finding.id)),
            )
            for row in members:
                if row is not winner:
                    row.points = 0.0
                    row.note = f"dedup: counted under {winner.finding.id} ({group_name})"

    def score(
        self,
        findings: Iterable[Finding],
        stats: ScanStats | None = None,
        *,
        analysis_incomplete: bool = False,
    ) -> ScoreResult:
        """Compute the deterministic score of the counted findings (``Finding.counts``)."""
        counted = sorted((f for f in findings if f.counts), key=lambda f: f.id)
        rows = [self._row(f) for f in counted]
        self._dedup(rows)
        criticals = _floor_ids(rows, Severity.CRITICAL)
        highs = _floor_ids(rows, Severity.HIGH)
        if criticals:
            for row in rows:
                if row.points < 0:
                    row.points = 0.0
                    row.note = "negated: critical present"
            for row in rows:
                if row.finding.id in criticals and row.note is None:
                    row.note = "floor_reason"
        categories = self._categories(rows)
        raw_total = round_half_up(sum(c.capped for c in categories))
        floor = 0
        floor_reason: tuple[str, ...] = ()
        if criticals:
            floor, floor_reason = self.critical_floor, criticals
        elif highs and raw_total < self.weights.high_floor and not any(r.points < 0 for r in rows):
            # Only when it lifts the score; a counted trust signal (valid
            # signature) outweighs the high floor. One reason: the top high.
            top = max(
                (r for r in rows if r.finding.id in highs),
                key=lambda r: (r.points, _neg_id(r.finding.id)),
            )
            floor, floor_reason = self.weights.high_floor, (top.finding.id,)
        score = max(min(max(raw_total, 0), 100), floor)
        risk_relevant = any(f.severity is not Severity.INFO for f in counted)
        low_visibility = _low_visibility(counted, stats)
        confidence = self._confidence(counted, stats)
        verdict = self._verdict(score, risk_relevant, analysis_incomplete or low_visibility)
        if low_visibility and verdict is Verdict.INCONCLUSIVE:
            confidence = ScoreConfidence.LOW
        return ScoreResult(
            version=self.weights.version,
            score=score,
            raw_total=raw_total,
            floor=floor,
            floor_reason=floor_reason,
            risk_level=RiskLevel.from_score(score),
            verdict=verdict,
            confidence=confidence,
            categories=categories,
            contributions=tuple(
                Contribution(
                    finding_id=r.finding.id,
                    check_id=r.finding.check_id,
                    category=r.finding.score_category,
                    base=r.base,
                    base_source=r.base_source,
                    evidence_kind=r.finding.evidence_kind,
                    factor=r.factor,
                    points=r.points,
                    note=r.note,
                    evidence_factor=r.evidence_factor,
                    confidence_factor=r.confidence_factor,
                )
                for r in rows
            ),
            weights_calibrated=self.weights.calibrated,
        )

    def _categories(self, rows: list[_Row]) -> tuple[CategoryScore, ...]:
        sums: dict[ScoreCategory, float] = defaultdict(float)
        for row in rows:
            sums[row.finding.score_category] += row.points
        out = []
        for cat in ScoreCategory:
            lo, hi = self.weights.categories[cat]
            raw = round(sums.get(cat, 0.0), 4)
            out.append(CategoryScore(cat, lo, hi, raw, float(min(max(raw, lo), hi))))
        return tuple(out)

    @staticmethod
    def _verdict(score: int, risk_relevant: bool, incomplete: bool) -> Verdict:
        if not risk_relevant:
            return Verdict.INCONCLUSIVE if incomplete else Verdict.NO_STATIC_EVIDENCE
        verdict = band_verdict(score)
        if incomplete and verdict is Verdict.LIKELY_BENIGN:
            return Verdict.INCONCLUSIVE
        return verdict

    @staticmethod
    def _confidence(counted: list[Finding], stats: ScanStats | None) -> ScoreConfidence:
        strong_critical = any(
            f.severity is Severity.CRITICAL
            and f.evidence_kind in _STRONG_KINDS
            and f.confidence is FindingConfidence.HIGH
            for f in counted
        )
        if strong_critical:
            return ScoreConfidence.HIGH
        if stats is not None:
            if stats.coverage_ratio < COVERAGE_WARNING_RATIO:
                return ScoreConfidence.LOW
            visibility_gap = any(stats.skipped_by_reason.get(r, 0) for r in _VISIBILITY_SKIPS)
            high_or_critical = any(f.severity.rank >= Severity.HIGH.rank for f in counted)
            if visibility_gap and not high_or_critical:
                return ScoreConfidence.LOW
        return ScoreConfidence.MODERATE


def _floor_ids(rows: list[_Row], severity: Severity) -> tuple[str, ...]:
    """Ids of counted findings of ``severity``, one per check (ANL-11: no repeats)."""
    by_check: dict[str, str] = {}
    for row in rows:
        if row.finding.severity is severity and row.note != "info":
            by_check.setdefault(row.finding.check_id, row.finding.id)
    return tuple(sorted(by_check.values()))


def _low_visibility(counted: list[Finding], stats: ScanStats | None) -> bool:
    """True when content could not be inspected (encrypted skips or CMB-010; ANL-10)."""
    if any(f.check_id == LOW_VISIBILITY_CHECK for f in counted):
        return True
    return stats is not None and bool(stats.skipped_by_reason.get(SkipReason.ENCRYPTED.value, 0))


def _neg_id(finding_id: str) -> tuple[int, ...]:
    """Sort key making the *lowest* id win ties under ``max``."""
    return tuple(-ord(c) for c in finding_id)
