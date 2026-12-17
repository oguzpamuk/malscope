"""Deterministic scorer det-v1.1.0: AC-12 scenarios, properties, explainability."""

from __future__ import annotations

import random

import pytest
from factories import finding, stats

from malscope.core.enums import (
    EvidenceKind,
    FindingConfidence,
    RiskLevel,
    ScoreCategory,
    ScoreConfidence,
    Severity,
    Verdict,
)
from malscope.core.errors import ConfigError
from malscope.scoring.deterministic import (
    DeterministicScorer,
    Weights,
    load_weights,
    round_half_up,
)

C, S, D, SIG, M = (
    ScoreCategory.CAPABILITY,
    ScoreCategory.STRUCTURE,
    ScoreCategory.DELIVERY,
    ScoreCategory.SIGNATURE,
    ScoreCategory.META,
)
SS, ST, DS, INF = (
    EvidenceKind.STATIC_STRUCTURE,
    EvidenceKind.STATIC_STRING,
    EvidenceKind.DECODED_STRING,
    EvidenceKind.INFERRED,
)


def _score(fs, **kw):
    return DeterministicScorer(**kw).score(fs, stats())


def test_catalog_example_9_4_equals_85():
    """CAT §9.4 chain with ADR-17 factors: delivery 30 + capability 50 + signature 5 = 85."""
    fs = [
        finding(
            "F-0001",
            "ARC-003",
            severity=Severity.HIGH,
            category=D,
            kind=SS,
            rule_ref="11.3/delivery/container_executable",
            dedup_key="container_exec",
        ),
        finding(
            "F-0002",
            "ARC-006",
            severity=Severity.HIGH,
            category=D,
            kind=SS,
            dedup_key="container_exec",
        ),
        finding(
            "F-0003",
            "LNK-007",
            severity=Severity.MEDIUM,
            category=D,
            kind=SS,
            rule_ref="11.3/delivery/double_ext_rtlo_icon",
        ),
        finding(
            "F-0004",
            "GEN-002",
            severity=Severity.HIGH,
            category=D,
            kind=SS,
            rule_ref="11.3/delivery/double_ext_rtlo_icon",
        ),
        finding(
            "F-0005",
            "LNK-001",
            severity=Severity.HIGH,
            category=C,
            kind=SS,
            rule_ref="11.3/capability/download_cradle",
            dedup_key="lolbin_exec",
        ),
        finding(
            "F-0006",
            "SCR-002",
            severity=Severity.HIGH,
            category=C,
            kind=SS,
            rule_ref="11.3/capability/layered_obfuscation",
            dedup_key="obfuscation",
        ),
        finding(
            "F-0007",
            "SCR-005",
            severity=Severity.CRITICAL,
            category=C,
            kind=DS,
            rule_ref="11.3/capability/download_cradle",
            dedup_key="download_exec",
        ),
        finding(
            "F-0008",
            "CMB-003",
            severity=Severity.CRITICAL,
            category=D,
            kind=SS,
            rule_ref="11.3/delivery/container_executable",
            dedup_key="container_exec",
        ),
        finding(
            "F-0009",
            "PE-028",
            severity=Severity.LOW,
            category=SIG,
            kind=SS,
            rule_ref="11.3/signature/unsigned",
        ),
    ]
    r = _score(fs)
    assert r.score == 85
    cats = {c.category: c for c in r.categories}
    # LNK-007 is medium: its rule_ref base 15 is capped at 10 (det-v1.1.0, ANL-04/S3).
    assert cats[D].raw == 40 and cats[D].capped == 30
    assert cats[C].raw == 55 and cats[C].capped == 50
    assert cats[SIG].capped == 5
    assert r.floor == 70 and r.floor_reason == ("F-0007", "F-0008")
    rows = {c.finding_id: c for c in r.contributions}
    # det-v1.1.0 (ANL-17/S5): on equal points the critical CMB-003 wins the dedup group.
    assert rows["F-0002"].points == 0 and "counted under F-0008" in rows["F-0002"].note
    assert rows["F-0001"].points == 0 and "counted under F-0008" in rows["F-0001"].note
    assert rows["F-0008"].points == 15 and rows["F-0008"].note == "floor_reason"
    assert rows["F-0007"].base_source == "rule_ref" and rows["F-0007"].note == "floor_reason"
    assert r.verdict is Verdict.MALICIOUS and r.risk_level is RiskLevel.CRITICAL
    assert len(r.contributions) == len(fs)  # every finding explained, zero rows too


@pytest.mark.parametrize(
    ("findings_spec", "expected"),
    [
        # 1 single high, structure evidence: 15 -> high floor 20 (det-v1.1.0, S4)
        ([("F-0001", "PE-005", Severity.HIGH, C, SS, FindingConfidence.HIGH)], 20),
        # 2 medium string, medium confidence: 8 * 0.7 * 0.85 = 4.76 -> 5
        ([("F-0001", "STR-002", Severity.MEDIUM, C, ST, FindingConfidence.MEDIUM)], 5),
        # 3 low inferred low confidence: 3 * 0.5 * 0.6 = 0.9 -> 1
        ([("F-0001", "PE-020", Severity.LOW, C, INF, FindingConfidence.LOW)], 1),
        # 4 three delivery highs capped at 30
        (
            [
                (f"F-000{i}", f"GEN-00{i}", Severity.HIGH, D, SS, FindingConfidence.HIGH)
                for i in (1, 2, 3)
            ],
            30,
        ),
        # 5 four capability highs: 60 -> cap 50
        (
            [
                (f"F-000{i}", f"SCR-00{i}", Severity.HIGH, C, SS, FindingConfidence.HIGH)
                for i in (1, 2, 3, 4)
            ],
            50,
        ),
        # 6 structure 2 high + capability 1 medium: 30 + 8 = 38
        (
            [
                ("F-0001", "PE-001", Severity.HIGH, S, SS, FindingConfidence.HIGH),
                ("F-0002", "PE-002", Severity.HIGH, S, SS, FindingConfidence.HIGH),
                ("F-0003", "SCR-001", Severity.MEDIUM, C, SS, FindingConfidence.HIGH),
            ],
            38,
        ),
        # 7 critical alone: 25 -> floor 70
        ([("F-0001", "SCR-005", Severity.CRITICAL, C, DS, FindingConfidence.HIGH)], 70),
        # 8 everything capped: 30+30+50+... = 100 max
        (
            [
                (f"F-00{i:02d}", f"GEN-0{i:02d}", Severity.HIGH, cat, SS, FindingConfidence.HIGH)
                for i, cat in enumerate([D] * 3 + [S] * 3 + [C] * 4 + [M] * 2, start=1)
            ],
            100,
        ),
        # 9 info only: 0
        ([("F-0001", "GEN-014", Severity.INFO, M, SS, FindingConfidence.HIGH)], 0),
        # 10 meta capped at 15: 2 highs = 30 -> 15, + delivery medium 8 = 23
        (
            [
                ("F-0001", "STR-007", Severity.HIGH, M, SS, FindingConfidence.HIGH),
                ("F-0002", "GEN-014", Severity.HIGH, M, SS, FindingConfidence.HIGH),
                ("F-0003", "GEN-001", Severity.MEDIUM, D, SS, FindingConfidence.HIGH),
            ],
            23,
        ),
    ],
)
def test_ac12_hand_computed_scenarios(findings_spec, expected):
    fs = [
        finding(fid, cid, severity=sev, category=cat, kind=kind, confidence=conf)
        for fid, cid, sev, cat, kind, conf in findings_spec
    ]
    r = _score(fs)
    assert r.score == expected
    if any(f.severity is Severity.CRITICAL for f in fs):
        assert r.score >= 70


def test_base_source_priority_adr18():
    f = finding("F-0001", "PE-010", rule_ref="11.3/capability/injection_shellcode")
    assert _score([f]).contributions[0].base_source == "rule_ref"
    assert _score([f], spec_points={"PE-010": 12}).contributions[0].base_source == "check_metadata"
    r = _score([f], spec_points={"PE-010": 12}, check_points={"PE-010": 7})
    assert r.contributions[0].base_source == "config" and r.contributions[0].points == 7
    g = finding("F-0002", "PE-011", rule_ref="unknown/rule")
    assert _score([g]).contributions[0].base_source == "severity_default"


def test_negative_points_zeroed_when_critical():
    trust = finding(
        "F-0002",
        "PE-040",
        severity=Severity.LOW,
        category=SIG,
        rule_ref="11.3/signature/valid_trusted",
    )
    high = finding("F-0001", "PE-010", severity=Severity.HIGH)
    r = _score([high, trust])
    assert {c.finding_id: c.points for c in r.contributions}["F-0002"] == -20
    assert r.score == 0  # 15 - 20 -> clamped 0; a trust signal disables the high floor
    crit = finding("F-0003", "SCR-005", severity=Severity.CRITICAL)
    r2 = _score([high, trust, crit])
    row = {c.finding_id: c for c in r2.contributions}["F-0002"]
    assert row.points == 0 and row.note == "negated: critical present"


def test_suppressed_findings_are_ignored():
    f = finding("F-0001", "STR-011", severity=Severity.HIGH, suppressed_by="SCR-006")
    r = _score([f])
    assert r.score == 0 and r.contributions == () and r.verdict is Verdict.NO_STATIC_EVIDENCE


def test_no_findings_and_incomplete_verdicts():
    assert _score([]).verdict is Verdict.NO_STATIC_EVIDENCE
    r = DeterministicScorer().score([], stats(), analysis_incomplete=True)
    assert r.verdict is Verdict.INCONCLUSIVE
    low = finding("F-0001", "GEN-005", severity=Severity.LOW)
    assert _score([low]).verdict is Verdict.LIKELY_BENIGN
    r2 = DeterministicScorer().score([low], stats(), analysis_incomplete=True)
    assert r2.verdict is Verdict.INCONCLUSIVE


def test_confidence_rules():
    crit = finding("F-0001", "SCR-005", severity=Severity.CRITICAL, kind=DS)
    assert _score([crit]).confidence is ScoreConfidence.HIGH
    med = finding("F-0001", "STR-002", severity=Severity.MEDIUM)
    assert _score([med]).confidence is ScoreConfidence.MODERATE
    low_cov = stats(passed=10, hit=1, skipped=10)
    assert DeterministicScorer().score([med], low_cov).confidence is ScoreConfidence.LOW
    gap = stats(skipped=1, skipped_by_reason={"parse_failed": 1})
    assert DeterministicScorer().score([med], gap).confidence is ScoreConfidence.LOW


def _random_findings(rng: random.Random, n: int):
    sevs = list(Severity)
    cats = list(ScoreCategory)
    out = []
    for i in range(n):
        out.append(
            finding(
                f"F-{i + 1:04d}",
                f"GEN-{rng.randint(1, 30):03d}",
                severity=rng.choice(sevs),
                category=rng.choice(cats),
                kind=rng.choice(list(EvidenceKind)),
                confidence=rng.choice(list(FindingConfidence)),
                dedup_key=rng.choice([None, "grp_a", "grp_b"]),
            )
        )
    return out


@pytest.mark.parametrize("seed", range(25))
def test_properties(seed):
    """Range, order independence, monotonicity, info/dedup invariance, critical floor."""
    rng = random.Random(seed)  # noqa: S311 - test data
    fs = _random_findings(rng, rng.randint(0, 25))
    scorer = DeterministicScorer()
    base = scorer.score(fs, stats())
    assert 0 <= base.score <= 100
    shuffled = list(fs)
    rng.shuffle(shuffled)
    assert scorer.score(shuffled, stats()) == base
    if any(f.severity is Severity.CRITICAL for f in fs):
        assert base.score >= 70
    info = finding("F-9001", "GEN-099", severity=Severity.INFO)
    assert scorer.score([*fs, info], stats()).score == base.score
    pos = finding("F-9002", "SCR-099", severity=Severity.HIGH, category=ScoreCategory.CAPABILITY)
    assert scorer.score([*fs, pos], stats()).score >= base.score
    if fs:
        dup = fs[0]
        import dataclasses

        copy = dataclasses.replace(dup, id="F-9999", dedup_key=dup.dedup_key or dup.check_id)
        assert scorer.score([*fs, copy], stats()).score == base.score


def test_round_half_up():
    assert round_half_up(4.5) == 5 and round_half_up(2.5) == 3 and round_half_up(-2.5) == -3


def test_weights_load_and_strictness(tmp_path):
    w = load_weights()
    assert (
        w.evidence_factor[EvidenceKind.STATIC_STRUCTURE]
        == w.evidence_factor[EvidenceKind.STATIC_CODE]
        == 1.0
    )
    assert w.evidence_factor[EvidenceKind.STATIC_STRING] == 0.7
    assert w.categories[ScoreCategory.META] == (0, 15)
    assert w.severity_default[Severity.CRITICAL] == 25
    with pytest.raises(ConfigError):
        Weights.from_mapping({"bogus": 1})
    bad = tmp_path / "w.toml"
    bad.write_text("version = 1\n[severity_default]\n", encoding="utf-8")
    with pytest.raises(ConfigError):
        load_weights(bad)
