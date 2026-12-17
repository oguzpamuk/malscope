"""Deterministic fallback in the AI result shape (AIS §2.5/§7.4, FR-35).

When the AI is not used (disabled, no key, error, invalid answer) the report
still gets the same fields: ``provider = "fallback"``, ``model =
"deterministic"``, ``score = None`` (contract: the AI score exists only when
``status == ok``; the final score is the deterministic one), and template
texts built only from pipeline data (no sample text, no model text):
rationale, key findings (largest contributions), recommended actions and
limitations. No network, no key, same input -> same output.
"""

from __future__ import annotations

from typing import Final

from malscope.core.enums import AIStatus, RiskLevel
from malscope.core.models import AIScoreResult, KeyFinding, ScanStats, ScoreResult, TokenUsage

__all__ = ["FALLBACK_MODEL", "FALLBACK_PROVIDER", "FallbackProvider"]

FALLBACK_PROVIDER: Final = "fallback"
FALLBACK_MODEL: Final = "deterministic"

_BAND_ACTIONS: Final[dict[RiskLevel, tuple[str, ...]]] = {
    RiskLevel.CRITICAL: (
        "Start the incident response procedure and contain affected hosts",
        "Block the listed (defanged) IOCs",
        "Hunt for related artifacts",
    ),
    RiskLevel.HIGH: (
        "Escalate to an analyst and run a broad hunt",
        "Consider temporary blocking of the listed IOCs",
    ),
    RiskLevel.MEDIUM: ("Gather context; detonate in an isolated sandbox if needed",),
    RiskLevel.LOW: ("Close with justification, noting the static analysis scope",),
}


class FallbackProvider:
    """Builds the fallback :class:`AIScoreResult` from the deterministic score."""

    kind = FALLBACK_PROVIDER
    model = FALLBACK_MODEL

    def build(
        self,
        det: ScoreResult,
        stats: ScanStats,
        *,
        status: AIStatus,
        reason: str | None,
        prompt_version: str,
        injection_observed: bool = False,
        attempts: int = 0,
        latency_ms: int = 0,
        usage: TokenUsage | None = None,
        payload_sha256: str | None = None,
        payload_bytes: int = 0,
        findings_sent: int = 0,
        findings_omitted: int = 0,
        redactions: dict[str, int] | None = None,
        flags: tuple[str, ...] = (),
        provider: str | None = None,
        model: str | None = None,
        request_id: str | None = None,
    ) -> AIScoreResult:
        """Return the fallback result; ``provider``/``model`` record a failed AI attempt."""
        top = sorted(
            (c for c in det.contributions if c.points != 0),
            key=lambda c: (-abs(c.points), c.finding_id),
        )[:8]
        check_of = {c.finding_id: c.check_id for c in det.contributions}
        floor = (
            f"{det.floor} via "
            + ", ".join(f"{i} ({check_of.get(i, '?')})" for i in det.floor_reason)
            if det.floor_reason
            else "none"
        )
        # ANL-22: name the check and its points, not only the finding id.
        contributors = (
            ", ".join(f"{c.finding_id} {c.check_id} {c.points:g}" for c in top[:3]) or "none"
        )
        rationale = (
            f"Deterministic score {det.score} ({det.risk_level.value}). "
            f"Top contributors: {contributors}. Floor: {floor}. "
            f"AI not used: {status.value}/{reason or 'n/a'}."
        )
        key_findings = tuple(
            KeyFinding(
                id=c.finding_id,
                direction="increases_risk" if c.points > 0 else "decreases_risk",
                weight=(
                    "major"
                    if abs(c.points) >= 15
                    else "moderate" if abs(c.points) >= 7 else "minor"
                ),
                contribution=f"{c.check_id}: {c.base:g} x {c.factor:g} = {c.points:g}",
            )
            for c in top
        )
        actions = list(_BAND_ACTIONS[det.risk_level])
        if stats.skipped_by_reason.get("encrypted") or any(
            c.category.value == "structure" and c.points > 0 for c in det.contributions
        ):
            actions.append("Escalate to reverse engineering / dynamic analysis (CL 12.1)")
        if stats.coverage_ratio < 0.90:
            actions.append("Install missing dependencies and re-run")
        limitations = [f"AI scoring not used ({status.value}: {reason or 'n/a'})"]
        if stats.skipped_total:
            parts = ", ".join(f"{k} {v}" for k, v in sorted(stats.skipped_by_reason.items()))
            limitations.append(f"{stats.skipped_total} checks skipped ({parts})")
        limitations.append(f"Coverage ratio {stats.coverage_ratio:.1%}")
        if not det.weights_calibrated:
            limitations.append("Deterministic weights are not calibrated")
        if det.score < 20:
            limitations.append("Within static analysis scope")
        return AIScoreResult(
            status=status,
            provider=provider or FALLBACK_PROVIDER,
            model=model or FALLBACK_MODEL,
            prompt_version=prompt_version,
            reason=reason,
            score=None,
            verdict=None,
            confidence=None,
            rationale=rationale,
            key_findings=key_findings,
            recommended_actions=tuple(actions[:5]),
            limitations=tuple(limitations[:5]),
            injection_observed=injection_observed,
            attempts=attempts,
            latency_ms=latency_ms,
            request_id=request_id,
            usage=usage or TokenUsage(),
            payload_sha256=payload_sha256,
            payload_bytes=payload_bytes,
            findings_sent=findings_sent,
            findings_omitted=findings_omitted,
            redactions=dict(redactions or {}),
            flags=tuple(sorted({*flags, "fallback"})),
        )
