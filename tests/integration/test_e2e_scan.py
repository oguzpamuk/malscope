"""End-to-end scan through real spawned workers (stub plugins and the real registries)."""

from __future__ import annotations

import os
from dataclasses import replace

import pytest
from malscope_testplugins import make_container

from malscope.config.schema import MalscopeConfig
from malscope.core.enums import CheckStatus, SkipReason, Verdict
from malscope.core.models import Report
from malscope.core.serde import dumps, loads
from malscope.pipeline.jobconfig import PluginSet
from malscope.pipeline.orchestrator import (
    ScanError,
    ScanOptions,
    UnavailableScorer,
    resolve_scorer,
    scan,
    scan_many,
)
from malscope.pipeline.summary import headline_text, short_text, summarize
from malscope.safety.limits import Limits

STUB = PluginSet(
    check_packages=("malscope_testplugins.checks",),
    analyzer_packages=("malscope_testplugins.analyzers",),
    extractor_packages=("malscope_testplugins.extractors",),
    type_detector="malscope_testplugins.typedetect:detect",
    correlation_packages=("malscope_testplugins.correlation",),
)
REGISTERED = 11  # TST-001..010 + TSC-001


def opts(**kw):
    return ScanOptions(
        plugins=STUB, kill_grace_s=0.5, reference_time_utc="2026-10-30T00:00:00Z", **kw
    )


def cfg(tmp_path, **limits):
    return MalscopeConfig(
        limits=Limits(**{"artifact_timeout_s": 3, **limits}), temp_root=str(tmp_path)
    )


def sample(tmp_path, data, name="sample.bin"):
    p = tmp_path / "in" / name
    p.parent.mkdir(exist_ok=True)
    p.write_bytes(data)
    return p


def assert_counts_consistent(report: Report) -> None:
    """The user-facing check-count metric is exact and consistent everywhere (FR-19, AC-06/07)."""
    s = report.check_stats
    assert s.invariant_holds()
    assert len(report.check_results) == s.registered_checks * s.artifacts
    statuses = [r.status for r in report.check_results]
    assert s.passed == statuses.count(CheckStatus.PASSED)
    assert s.hit == statuses.count(CheckStatus.HIT)
    assert s.evaluated == s.passed + s.hit
    assert s.not_applicable + s.skipped_total + s.error == len(statuses) - s.evaluated
    assert sum(s.skipped_by_reason.values()) == s.skipped_total
    assert sum(a.evaluated for a in s.by_artifact) == s.evaluated
    counted = [f for f in report.findings if f.counts]
    assert report.finding_stats.total == len(counted)
    assert report.finding_stats.suppressed == len(report.findings) - len(counted)
    assert sum(report.finding_stats.by_severity.values()) == len(counted)
    hit_pairs = {
        (r.check_id, r.artifact_id) for r in report.check_results if r.status is CheckStatus.HIT
    }
    assert {(f.check_id, f.artifact_id) for f in report.findings} <= hit_pairs
    summary = summarize(report)
    expected = f"{s.evaluated} checks run, {len(counted)} findings."
    assert short_text(summary) == expected
    first = headline_text(summary).splitlines()[0]
    assert f"{s.evaluated} checks evaluated on {s.artifacts} artifacts" in first
    again = loads(Report, dumps(report))  # strict JSON round-trip (JSON report == model)
    assert again.check_stats == s and again.finding_stats == report.finding_stats


def test_e2e_tree_findings_counts_and_headline(tmp_path):
    inner = make_container(
        [
            ("evil.txt", b"EVIL http://evil.invalid/x CRIT"),
            ("copy.txt", b"EVIL http://evil.invalid/x CRIT"),
        ]
    )
    data = make_container([("a.txt", b"hello"), ("inner.zip", inner), ("prog.exe", b"MZ....")])
    report = scan(sample(tmp_path, data), cfg(tmp_path), options=opts())
    assert_counts_consistent(report)
    s = report.check_stats
    assert (s.registered_checks, s.artifacts) == (REGISTERED, 5)
    assert s.skipped_by_reason == {"missing_dependency": 5} and s.missing_dependencies == (
        "yara-python",
    )
    assert s.patterns_evaluated > 0
    assert [n.path for n in report.tree][-1] == "sample.bin > inner.zip > copy.txt"
    assert report.tree[-1].duplicate
    leaf = next(f for f in report.findings if f.check_id == "TST-001" and f.artifact_id == "A-0005")
    assert leaf.artifact_paths == (
        "sample.bin > inner.zip > evil.txt",
        "sample.bin > inner.zip > copy.txt",
    )
    crit = next(f for f in report.findings if f.check_id == "TST-008")
    assert crit.severity.value == "critical" and crit.severity_reason == "CRIT marker present"
    cmb = next(f for f in report.findings if f.check_id == "TSC-001")
    assert cmb.id == "F-0001" and all(e.value.startswith("F-") for e in cmb.evidence)
    assert {i.value for i in report.iocs} == {"http://evil.invalid/x"}
    assert report.scoring.final_score >= 70  # critical floor (ADR-06), whatever scorer is installed
    assert not report.analysis_incomplete and not report.integrity_error
    assert report.target.sha256_before == report.target.sha256_after
    assert report.limits_effective["max_depth"] == 8


def test_ac05_sample_unchanged_and_no_temp_left(tmp_path):
    p = sample(tmp_path, make_container([("a.txt", b"EVIL")]))
    before = (p.read_bytes(), p.stat().st_mtime_ns)
    scan(p, cfg(tmp_path), options=opts())
    assert (p.read_bytes(), p.stat().st_mtime_ns) == before
    assert not [x for x in tmp_path.iterdir() if x.name.startswith("malscope-")]


def test_ac08_exception_isolated_and_suppression(tmp_path):
    data = make_container([("boom.txt", b"BOOM"), ("spec.txt", b"SPECIFIC-EVIL")])
    report = scan(sample(tmp_path, data), cfg(tmp_path), options=opts())
    assert_counts_consistent(report)
    err = [r for r in report.check_results if r.status is CheckStatus.ERROR]
    assert [(r.check_id, r.artifact_id) for r in err] == [("TST-004", "A-0002")]
    assert err[0].detail == "RuntimeError: boom\\x0aforged-log-line"
    sup = next(f for f in report.findings if f.check_id == "TST-001" and f.artifact_id == "A-0003")
    assert sup.suppressed_by == "TST-007"
    # the root container's bytes contain the same marker, so it is suppressed there too
    assert all(f.suppressed_by == "TST-007" for f in report.findings if f.check_id == "TST-001")
    # A4b member echo: the root's TST-007 hit only repeats the member's evidence
    # (stored container bytes), so the member owns it and the root copy is suppressed.
    root_echo = next(
        f for f in report.findings if f.check_id == "TST-007" and f.artifact_id == "A-0001"
    )
    member = next(
        f for f in report.findings if f.check_id == "TST-007" and f.artifact_id != "A-0001"
    )
    # ANL-11: the suppressor is the member's finding id, not the check id itself.
    assert root_echo.suppressed_by == member.id
    assert report.finding_stats.suppressed == 3


def _normalise(report: Report) -> str:
    stripped = replace(
        report,
        run_id="",
        started_at="",
        finished_at="",
        duration_ms=0,
        check_results=tuple(replace(r, duration_ms=0) for r in report.check_results),
    )
    scoring = replace(stripped.scoring, ai=replace(stripped.scoring.ai, latency_ms=0))
    return dumps(replace(stripped, scoring=scoring))


def test_ac11_determinism(tmp_path):
    data = make_container(
        [("a.txt", b"EVIL http://x.invalid/"), ("b.zip", make_container([("c", b"CRIT")]))]
    )
    p = sample(tmp_path, data)
    assert _normalise(scan(p, cfg(tmp_path), options=opts())) == _normalise(
        scan(p, cfg(tmp_path), options=opts())
    )


def test_hard_kill_resume_keeps_invariant_and_fails_closed(tmp_path):
    """ST-69 / 12.4: a poisoned artifact never makes the result look benign."""
    data = make_container([("hang.txt", b"HANG-ANALYZE"), ("ok.txt", b"hello")])
    report = scan(sample(tmp_path, data), cfg(tmp_path, artifact_timeout_s=2), options=opts())
    assert_counts_consistent(report)
    assert report.analysis_incomplete
    assert "artifact_watchdog:A-0002:analyze" in report.incomplete_reasons
    assert report.scoring.verdict not in (Verdict.LIKELY_BENIGN, Verdict.NO_STATIC_EVIDENCE)
    timeouts = [r for r in report.check_results if r.skip_reason is SkipReason.TIMEOUT]
    assert timeouts and all(r.artifact_id == "A-0002" for r in timeouts)


def test_limits_depth_end_to_end(tmp_path):
    data = b"leaf"
    for i in range(6):
        data = make_container([(f"l{i}", data)])
    report = scan(sample(tmp_path, data), cfg(tmp_path, max_depth=2), options=opts())
    assert_counts_consistent(report)
    assert report.check_stats.artifacts == 3
    assert any(e.limit.value == "depth" for e in report.limit_events)
    assert any(
        n.not_analyzed_reason is SkipReason.LIMIT_REACHED and n.artifact_id == ""
        for n in report.tree
    )
    assert report.analysis_incomplete


def test_disable_glob_counts_as_skipped(tmp_path):
    c = replace(cfg(tmp_path), disable=("TST-00[12]",), severity_overrides={"TST-008": "low"})
    report = scan(sample(tmp_path, b"EVIL CRIT"), c, options=opts())
    assert_counts_consistent(report)
    # TST-002 is pe_group-only: row 2 (not_applicable) wins over row 3 (disabled)
    assert report.check_stats.skipped_by_reason["disabled_by_config"] == 1
    by_id = {r.check_id: r for r in report.check_results}
    assert by_id["TST-002"].status is CheckStatus.NOT_APPLICABLE
    assert [f.severity.value for f in report.findings if f.check_id == "TST-008"] == ["low"]


def test_scan_many_directory_symlink_and_failures(tmp_path):
    d = tmp_path / "dir"
    (d / "sub").mkdir(parents=True)
    (d / "a.txt").write_bytes(b"EVIL")
    (d / "sub" / "b.txt").write_bytes(b"hello")
    (d / "link").symlink_to(d / "a.txt")
    batch = scan_many([d], cfg(tmp_path), jobs=2, options=opts())
    assert len(batch.reports) == 2 and not batch.failures
    assert [s.reason for s in batch.skipped] == ["symlink"]
    for report in batch.reports:
        assert_counts_consistent(report)
    with pytest.raises(ScanError):
        scan(tmp_path / "missing.bin", cfg(tmp_path), options=opts())


def test_secret_env_scrubbed_before_spawn(tmp_path, monkeypatch):
    monkeypatch.setenv("MALSCOPE_AI_API_KEY", "sk-ant-test-key")
    report = scan(sample(tmp_path, b"x"), cfg(tmp_path), options=opts(), scorer=UnavailableScorer())
    assert "MALSCOPE_AI_API_KEY" not in os.environ
    assert all(
        r.status is not CheckStatus.HIT for r in report.check_results if r.check_id == "TST-009"
    )
    assert report.scoring.verdict is Verdict.INCONCLUSIVE
    assert "scoring_unavailable" in report.warnings
    assert "sk-ant-test-key" not in dumps(report)


def test_wp5_scorer_is_picked_up_automatically():
    scorer = resolve_scorer(MalscopeConfig())
    assert callable(scorer.score)


def test_real_registries_end_to_end(tmp_path):
    """Production PluginSet: WP-2/3/4 registries are used as they are (whatever is present)."""
    p = sample(
        tmp_path, b"Hello, this is a harmless text file. http://example.invalid/\n", "note.txt"
    )
    pe = sample(tmp_path, b"MZ" + b"\x00" * 200, "doc.pdf")
    for path in (p, pe):
        report = scan(path, cfg(tmp_path), options=ScanOptions(kill_grace_s=0.5))
        assert_counts_consistent(report)
        assert report.check_stats.artifacts >= 1
        ids = {r.check_id for r in report.check_results}
        assert len(ids) == report.check_stats.registered_checks
