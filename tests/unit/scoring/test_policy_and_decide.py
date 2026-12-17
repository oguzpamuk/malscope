"""ADR-06 final-score policy and ADR-04 AI decision / key table."""

from __future__ import annotations

import pytest
from factories import ai_ok, det_result, finding

from malscope.config.schema import AIConfig, resolve_api_key
from malscope.core.enums import AIStatus, FinalScoreSource, ScoreConfidence, Severity, Verdict
from malscope.core.models import AIScoreResult
from malscope.scoring.decide import AIFlags, decide
from malscope.scoring.policy import PolicyInput, apply_policy

CRIT = finding("F-0001", "SCR-005", severity=Severity.CRITICAL)
HIGH = finding("F-0002", "LNK-001", severity=Severity.HIGH)


def _p(det, ai, findings=(HIGH,), inj=False, incomplete=False, profile="prd"):
    return apply_policy(PolicyInput(det, ai, tuple(findings), inj, incomplete, profile=profile))


# --------------------------- ADR-06 / §13.6 acceptance cases ------------------------
def test_critical_ai10_clamped_to_70_ac14():
    r = _p(det_result(74, floor=70, floor_reason=("F-0001",)), ai_ok(10), [CRIT])
    assert r.final_score == 70 and r.clamped and r.final_score_source is FinalScoreSource.AI_CLAMPED
    assert r.verdict is Verdict.MALICIOUS and r.floor_reason == ("F-0001",)
    assert r.policy_applied[0].code == "floor_clamp"
    assert "score_divergence" in r.warnings


def test_critical_ai85_not_clamped():
    r = _p(det_result(74, floor=70), ai_ok(85), [CRIT])
    assert r.final_score == 85 and not r.clamped and r.final_score_source is FinalScoreSource.AI


def test_no_critical_ai10_kept():
    r = _p(det_result(15), ai_ok(10), [HIGH])
    assert r.final_score == 10 and not r.clamped


def test_injection_d55_ai20():
    r = _p(det_result(55), ai_ok(20), inj=True)
    assert r.final_score == 55 and r.final_score_source is FinalScoreSource.AI_CLAMPED
    assert "score_divergence" in r.warnings
    assert "injection_no_downgrade" in [a.code for a in r.policy_applied]


def test_no_injection_d55_ai20():
    r = _p(det_result(55), ai_ok(20))
    assert r.final_score == 20 and "score_divergence" in r.warnings and not r.clamped


def test_divergence_threshold_is_strict():
    assert "score_divergence" not in _p(det_result(55), ai_ok(25)).warnings  # |30| not > 30
    assert "score_divergence" in _p(det_result(55), ai_ok(24)).warnings


def test_ai_injection_observed_triggers_no_downgrade_adr21():
    r = _p(det_result(55), ai_ok(20, injection=True))
    assert r.final_score == 55 and r.injection_detected


def test_injection_cannot_raise_above_ai():
    r = _p(det_result(30), ai_ok(80), inj=True)
    assert r.final_score == 80 and not r.clamped


def test_fallback_uses_deterministic():
    ai = AIScoreResult(AIStatus.DISABLED, "fallback", "deterministic", "v", reason="no_api_key")
    det = det_result(42)
    r = _p(det, ai)
    assert r.final_score == 42 and r.final_score_source is FinalScoreSource.DETERMINISTIC_FALLBACK
    assert "ai_not_used" in r.warnings and r.confidence is det.confidence


def test_incomplete_forbids_benign_and_caps_confidence():
    r = _p(det_result(5), ai_ok(5), incomplete=True)
    assert r.verdict is Verdict.INCONCLUSIVE
    assert r.confidence is ScoreConfidence.MODERATE
    assert "incomplete_no_benign" in [a.code for a in r.policy_applied]


def test_ai_inconclusive_kept_below_70():
    r = _p(det_result(40), ai_ok(40, verdict=Verdict.INCONCLUSIVE))
    assert r.verdict is Verdict.INCONCLUSIVE


def test_no_risk_relevant_findings_gives_no_static_evidence():
    info = finding("F-0001", "GEN-014", severity=Severity.INFO)
    r = _p(det_result(0), ai_ok(3), [info])
    assert r.verdict is Verdict.NO_STATIC_EVIDENCE


def test_strict_profile_rules():
    r = _p(det_result(80), ai_ok(20), profile="strict")
    assert r.final_score == 50 and "downward_divergence_clamp" in [a.code for a in r.policy_applied]
    r2 = _p(det_result(10), ai_ok(5), profile="strict")
    assert r2.verdict is Verdict.INCONCLUSIVE
    with pytest.raises(ValueError):
        _p(det_result(1), ai_ok(1), profile="bogus")


# --------------------------- ADR-04 key table ---------------------------------------
@pytest.mark.parametrize(
    ("env", "allow", "expected_source"),
    [
        ({}, False, "no_api_key"),
        ({"MALSCOPE_AI_API_KEY": "k1"}, False, "MALSCOPE_AI_API_KEY"),
        ({"ANTHROPIC_API_KEY": "k2"}, False, "no_api_key"),
        ({"ANTHROPIC_API_KEY": "k2"}, True, "ANTHROPIC_API_KEY"),
        ({"MALSCOPE_AI_API_KEY": "k1", "ANTHROPIC_API_KEY": "k2"}, True, "MALSCOPE_AI_API_KEY"),
        ({"MALSCOPE_AI_API_KEY": ""}, False, "no_api_key"),
    ],
)
def test_adr04_key_resolution(env, allow, expected_source):
    _, source = resolve_api_key(AIConfig(allow_anthropic_env_key=allow), env)
    assert source == expected_source


@pytest.mark.parametrize(
    ("cfg", "flags", "has_key", "status", "reason", "call"),
    [
        (AIConfig(), AIFlags(offline=True), True, AIStatus.DISABLED, "offline", False),
        (AIConfig(), AIFlags(no_ai=True), True, AIStatus.DISABLED, "--no-ai", False),
        (AIConfig(enabled=False), AIFlags(), True, AIStatus.DISABLED, "config", False),
        (AIConfig(enabled=False), AIFlags(force_ai=True), True, AIStatus.OK, None, True),
        (
            AIConfig(enabled=False),
            AIFlags(force_ai=True),
            False,
            AIStatus.DISABLED,
            "no_api_key",
            False,
        ),
        (AIConfig(), AIFlags(), False, AIStatus.DISABLED, "no_api_key", False),
        (
            AIConfig(min_severity="critical"),
            AIFlags(),
            True,
            AIStatus.SKIPPED_LOW_SEVERITY,
            "min_severity",
            False,
        ),
        (AIConfig(), AIFlags(), True, AIStatus.OK, None, True),
    ],
)
def test_adr04_decision_table(cfg, flags, has_key, status, reason, call):
    d = decide(cfg, flags, has_key=has_key, findings=[HIGH])
    assert (d.call, d.status, d.reason) == (call, status, reason)
    if reason == "no_api_key":
        assert d.warn  # never silent (S-01)


def test_decision_no_findings_and_circuit():
    d = decide(AIConfig(), AIFlags(), has_key=True, findings=[])
    assert d.status is AIStatus.SKIPPED_LOW_SEVERITY
    d2 = decide(AIConfig(), AIFlags(), has_key=True, findings=[HIGH], circuit_open=True)
    assert d2.status is AIStatus.UNAVAILABLE and d2.reason == "circuit_open"


def test_ai_and_no_ai_are_exclusive():
    with pytest.raises(ValueError):
        AIFlags(no_ai=True, force_ai=True)
