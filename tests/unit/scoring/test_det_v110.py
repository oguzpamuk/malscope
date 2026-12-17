"""det-v1.1.0 scoring changes (docs/review/ANALYST_REVIEW.md S1-S5, ANL-10, ANL-17)."""

from __future__ import annotations

from dataclasses import replace

from factories import finding, stats

from malscope.core.enums import (
    EvidenceKind,
    FindingConfidence,
    ScoreCategory,
    ScoreConfidence,
    Severity,
    Verdict,
)
from malscope.scoring.deterministic import DETERMINISTIC_VERSION, DeterministicScorer, load_weights

ST, SC, INF = EvidenceKind.STATIC_STRING, EvidenceKind.STATIC_CODE, EvidenceKind.INFERRED
C, D, SIG = ScoreCategory.CAPABILITY, ScoreCategory.DELIVERY, ScoreCategory.SIGNATURE


def _score(fs, **kw):
    return DeterministicScorer().score(fs, kw.pop("st", stats()), **kw)


def _row(result, fid="F-0001"):
    return next(c for c in result.contributions if c.finding_id == fid)


def test_weights_version_and_new_sections():
    w = load_weights()
    assert w.version == DETERMINISTIC_VERSION == "det-v1.1.0"
    assert w.severity_cap == {Severity.MEDIUM: 10.0, Severity.LOW: 5.0}
    assert w.high_floor == 20
    assert w.rules["11.3/delivery/archive_exploit"] == 20
    # category caps and severity defaults are unchanged (lead decision)
    assert w.categories[C] == (0, 50) and w.severity_default[Severity.HIGH] == 15


def test_s1_derived_confidence_is_not_applied_twice():
    """ANL-01: 20 x 0.7 (static-string) x 0.85 only when the check set "medium" itself."""
    base = finding(
        "F-0001",
        "OFF-002",
        kind=ST,
        confidence=FindingConfidence.MEDIUM,
        rule_ref="11.3/capability/autoexec_doc",
    )
    explicit = _row(_score([base]))
    assert explicit.points == 11.9 and explicit.confidence_factor == 0.85
    derived = _row(_score([replace(base, confidence_source="derived")]))
    assert derived.points == 14.0 and derived.confidence_factor == 1.0
    assert derived.evidence_factor == 0.7
    inferred = replace(base, evidence_kind=INF, confidence=FindingConfidence.LOW)
    assert _row(_score([replace(inferred, confidence_source="derived")])).points == 10.0


def test_s3_rule_points_capped_by_severity():
    """ANL-04: an un-raised medium/low finding never gets high rule points."""
    rule = "11.3/capability/layered_obfuscation"  # 15
    low = finding("F-0001", "SCR-011", severity=Severity.LOW, rule_ref=rule)
    med = finding("F-0002", "GEN-017", severity=Severity.MEDIUM, rule_ref=rule, dedup_key="x")
    high = finding("F-0003", "SCR-003", severity=Severity.HIGH, rule_ref=rule, dedup_key="y")
    r = _score([low, med, high])
    assert [_row(r, f).base for f in ("F-0001", "F-0002", "F-0003")] == [5, 10, 15]
    # score_points (ADR-18 source 2) are capped as well; config overrides are not
    s = DeterministicScorer(spec_points={"SCR-011": 30}, check_points={"GEN-017": 30})
    r2 = s.score([low, med], stats())
    assert _row(r2, "F-0001").base == 5 and _row(r2, "F-0002").base == 30


def test_s4_single_high_reaches_suspicious_band():
    """ANL-05: a counted high lifts the score to 20; floor_reason names it once."""
    f = finding("F-0001", "ARC-001", severity=Severity.HIGH, category=D)
    r = _score([f])
    assert r.raw_total == 15 and r.score == 20 and r.floor == 20
    assert r.floor_reason == ("F-0001",) and r.verdict is Verdict.SUSPICIOUS
    # not applied when the score is already higher
    g = finding(
        "F-0002", "PE-010", severity=Severity.HIGH, rule_ref="11.3/capability/download_cradle"
    )
    r2 = _score([f, g])
    assert r2.score == 35 and r2.floor == 0 and r2.floor_reason == ()


def test_s4_trust_signal_disables_high_floor():
    trust = finding(
        "F-0002",
        "PE-040",
        severity=Severity.LOW,
        category=SIG,
        rule_ref="11.3/signature/valid_trusted",
    )
    r = _score([finding("F-0001", "PE-010"), trust])
    assert r.score == 0 and r.floor == 0


def test_s5_tie_prefers_higher_severity():
    """ANL-17: a critical is never shown as "0, counted under" a medium with equal points."""
    med = finding("F-0001", "SCR-004", severity=Severity.MEDIUM, dedup_key="dl")
    crit = finding("F-0002", "SCR-005", severity=Severity.CRITICAL, dedup_key="dl")
    r = DeterministicScorer(check_points={"SCR-004": 20, "SCR-005": 20}).score([med, crit], stats())
    assert _row(r, "F-0002").points == 20 and _row(r, "F-0002").note == "floor_reason"
    assert "counted under F-0002" in (_row(r, "F-0001").note or "")


def test_floor_reason_lists_each_check_once():
    """ANL-11: two HTM-003 criticals (page + script) do not repeat in floor_reason."""
    a = finding("F-0001", "HTM-003", severity=Severity.CRITICAL, dedup_key="clickfix")
    b = finding("F-0004", "HTM-003", severity=Severity.CRITICAL, dedup_key="clickfix")
    assert _score([a, b]).floor_reason == ("F-0001",)


def test_anl10_encrypted_skip_makes_low_band_inconclusive():
    f = finding(
        "F-0001", "OFF-016", severity=Severity.MEDIUM, rule_ref="11.3/capability/persistence"
    )
    st = stats(skipped_by_reason={"encrypted": 12})
    r = _score([f], st=st)
    assert r.score == 10 and r.verdict is Verdict.INCONCLUSIVE
    assert r.confidence is ScoreConfidence.LOW
    # a high band stays as it is
    hi = finding("F-0002", "PE-010", rule_ref="11.3/capability/download_cradle")
    assert _score([f, hi], st=st).verdict is Verdict.SUSPICIOUS


def test_anl10_cmb010_info_makes_low_band_inconclusive():
    f = finding("F-0001", "PE-028", severity=Severity.LOW, rule_ref="11.3/signature/unsigned")
    cmb = finding("F-0002", "CMB-010", severity=Severity.INFO, category=ScoreCategory.META)
    assert _score([f]).verdict is Verdict.LIKELY_BENIGN
    assert _score([f, cmb]).verdict is Verdict.INCONCLUSIVE


def test_static_code_factor_is_full():
    f = finding("F-0001", "OFF-003", kind=SC, rule_ref="11.3/capability/download_cradle")
    assert _row(_score([f])).points == 20
