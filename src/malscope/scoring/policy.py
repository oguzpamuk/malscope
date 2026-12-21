"""Final-score policy (ADR-06, ADR-20, ADR-21, AIS §4.4, 05_ARCHITECTURE §13.6).

Rules, in order (each applied rule is recorded as a ``PolicyAction``):

* ``floor_clamp``: a counted critical finding -> ``F >= 70``.
* ``injection_no_downgrade``: prompt injection detected (scan, STR-007 or the
  model's own ``injection_observed``) -> ``F >= D``.
* ``downward_divergence_clamp`` (``strict`` profile only): ``D - A > 30`` ->
  ``F >= D - 30``.
* ``score_divergence``: ``|A - D| > 30`` -> warning only.
* ``range_clamp``: defensive clamp to 0..100.
* Verdict from the band of ``F``; an AI ``inconclusive`` below 70 is kept.
* ``incomplete_no_benign``: ``analysis_incomplete`` forbids ``likely_benign``
  and ``no_static_evidence`` (SEC-17).
* ``limited_visibility_no_benign``: checks skipped because content was
  encrypted, unparsable, too large or too slow (:func:`limited_visibility`),
  or a packer/low-visibility finding (:data:`LOW_VISIBILITY_CHECKS`), forbid
  ``likely_benign`` and ``no_static_evidence`` too: nothing found in content
  that could not be read is not a benign result.
* No risk-relevant finding and complete analysis -> ``no_static_evidence``.
* ``benign_requires_trust`` (``strict``): ``likely_benign`` -> ``inconclusive``.
* Confidence: the AI's if it was used, else the deterministic one; an
  incomplete analysis caps it at ``moderate``.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Final

from malscope.core.enums import (
    AIStatus,
    FinalScoreSource,
    RiskLevel,
    ScoreConfidence,
    Severity,
    SkipReason,
    Verdict,
)
from malscope.core.models import AIScoreResult, Finding, PolicyAction, ScoreResult, ScoringResult
from malscope.scoring.deterministic import band_verdict

__all__ = [
    "LOW_VISIBILITY_CHECKS",
    "POLICY_PROFILES",
    "VISIBILITY_SKIPS",
    "PolicyInput",
    "apply_policy",
    "limited_visibility",
]

POLICY_PROFILES: Final = ("prd", "strict")


@dataclass(frozen=True, slots=True)
class PolicyInput:
    """Everything the policy needs (no I/O, pure function input)."""

    deterministic: ScoreResult
    ai: AIScoreResult
    findings: tuple[Finding, ...]
    injection_detected: bool
    analysis_incomplete: bool
    limited_visibility: bool = False
    profile: str = "prd"
    critical_floor: int = 70
    divergence_threshold: int = 30


#: Skip reasons that mean content was not inspected (not setup gaps).
VISIBILITY_SKIPS: Final = frozenset(
    {
        SkipReason.ENCRYPTED.value,
        SkipReason.PARSE_FAILED.value,
        SkipReason.LIMIT_REACHED.value,
        SkipReason.TIMEOUT.value,
    }
)


#: Findings meaning the payload was not visible: a known packer/protector
#: section (PE-001) and the low-visibility correlation (CMB-010).
LOW_VISIBILITY_CHECKS: Final = frozenset({"PE-001", "CMB-010"})


def limited_visibility(skipped_by_reason: Mapping[str, int]) -> bool:
    """True when checks were skipped because content could not be read."""
    return any(n > 0 and str(r) in VISIBILITY_SKIPS for r, n in skipped_by_reason.items())


def apply_policy(p: PolicyInput) -> ScoringResult:  # noqa: C901 - linear rule list, kept readable
    """Return the final :class:`ScoringResult` (pure and deterministic)."""
    if p.profile not in POLICY_PROFILES:
        raise ValueError(f"unknown policy profile {p.profile!r}")
    det, ai = p.deterministic, p.ai
    counted = [f for f in p.findings if f.counts]
    criticals = tuple(sorted(f.id for f in counted if f.severity is Severity.CRITICAL))
    floor = p.critical_floor if criticals else 0
    injection = p.injection_detected or (ai.status is AIStatus.OK and ai.injection_observed)
    actions: list[PolicyAction] = []
    warnings: list[str] = []
    clamped = False
    ai_ok = ai.status is AIStatus.OK and ai.score is not None

    if ai_ok:
        assert ai.score is not None  # noqa: S101 - narrowed by ai_ok
        final = ai.score
        source = FinalScoreSource.AI
        if final < floor:
            actions.append(
                PolicyAction(
                    "floor_clamp", final, floor, "critical finding(s): " + ", ".join(criticals)
                )
            )
            final, clamped, source = floor, True, FinalScoreSource.AI_CLAMPED
        if injection and final < det.score:
            actions.append(
                PolicyAction(
                    "injection_no_downgrade",
                    final,
                    det.score,
                    "prompt injection detected; AI may not go below the deterministic score",
                )
            )
            final, clamped, source = det.score, True, FinalScoreSource.AI_CLAMPED
        if p.profile == "strict" and det.score - ai.score > p.divergence_threshold:
            target = det.score - p.divergence_threshold
            if final < target:
                actions.append(
                    PolicyAction("downward_divergence_clamp", final, target, "strict profile")
                )
                final, clamped, source = target, True, FinalScoreSource.AI_CLAMPED
        if abs(ai.score - det.score) > p.divergence_threshold:
            warnings.append("score_divergence")
            actions.append(
                PolicyAction(
                    "score_divergence",
                    ai.score,
                    det.score,
                    f"|AI - deterministic| > {p.divergence_threshold}",
                )
            )
    else:
        final, source = det.score, FinalScoreSource.DETERMINISTIC_FALLBACK
        warnings.append("ai_not_used")

    if not 0 <= final <= 100:
        bounded = min(max(final, 0), 100)
        actions.append(PolicyAction("range_clamp", final, bounded, "score outside 0..100"))
        final = bounded

    verdict = band_verdict(final)
    if ai_ok and ai.verdict is Verdict.INCONCLUSIVE and final < 70:
        verdict = Verdict.INCONCLUSIVE
    if not ai_ok:
        verdict = det.verdict
    risk_relevant = any(f.severity is not Severity.INFO for f in counted)
    if not risk_relevant and not p.analysis_incomplete and final < 20:
        verdict = Verdict.NO_STATIC_EVIDENCE
    if p.profile == "strict" and verdict is Verdict.LIKELY_BENIGN:
        actions.append(PolicyAction("benign_requires_trust", None, None, "no trust signal"))
        verdict = Verdict.INCONCLUSIVE
    if p.analysis_incomplete:
        warnings.append("analysis_incomplete")
        if verdict in (Verdict.LIKELY_BENIGN, Verdict.NO_STATIC_EVIDENCE):
            actions.append(
                PolicyAction("incomplete_no_benign", None, None, "analysis incomplete (SEC-17)")
            )
            verdict = Verdict.INCONCLUSIVE
    elif p.limited_visibility and verdict in (Verdict.LIKELY_BENIGN, Verdict.NO_STATIC_EVIDENCE):
        actions.append(
            PolicyAction(
                "limited_visibility_no_benign",
                None,
                None,
                "content not inspected (skipped checks or packed/encrypted finding)",
            )
        )
        verdict = Verdict.INCONCLUSIVE

    confidence = ai.confidence if ai_ok and ai.confidence is not None else det.confidence
    limited = p.analysis_incomplete or p.limited_visibility
    if limited and confidence is ScoreConfidence.HIGH:
        confidence = ScoreConfidence.MODERATE

    return ScoringResult(
        final_score=final,
        final_score_source=source,
        clamped=clamped,
        risk_level=RiskLevel.from_score(final),
        verdict=verdict,
        confidence=confidence,
        deterministic=det,
        ai=ai,
        floor=floor,
        floor_reason=criticals,
        injection_detected=injection,
        warnings=tuple(warnings),
        policy_applied=tuple(actions),
    )
