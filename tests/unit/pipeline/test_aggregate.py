"""Aggregate: merge, suppression, CMB, ids, synthesis, IOC and counting invariant."""

from __future__ import annotations

import pytest

from malscope.core import CheckOutcome, check
from malscope.core.check import CheckMeta, CheckSpec
from malscope.core.context import ScanSettings
from malscope.core.enums import (
    CheckScope,
    CheckStatus,
    EvidenceForm,
    LimitName,
    ScoreCategory,
    Severity,
    SkipReason,
)
from malscope.core.filetypes import FileType
from malscope.core.models import ArtifactNode, CheckResult, Evidence, FindingDraft, LimitEvent
from malscope.core.registry import CheckRegistry
from malscope.pipeline.aggregate import AggregateInput, aggregate, normalize_value
from malscope.pipeline.iocs import ioc_kind
from malscope.pipeline.stats import CountingInvariantError
from malscope.safety.limits import Limits
from malscope.testing import make_artifact
from malscope.worker.protocol import ArtifactDone, DraftRecord


def meta(cid, *, types=("*",), sev=Severity.MEDIUM, suppresses=(), root_only=False):
    spec = CheckSpec(
        id=cid,
        title=f"{cid} title",
        description=f"{cid} description",
        applies_to=types,
        default_severity=sev,
        score_category=ScoreCategory.STRUCTURE,
        checklist_ref="1",
        recommendation="rec",
        suppresses=suppresses,
        root_only=root_only,
    )
    return CheckMeta.from_spec(spec)


ROOT = make_artifact(FileType.ZIP, b"root", name="r.zip")
CHILD = make_artifact(
    FileType.TEXT, b"child", name="c.txt", artifact_id="A-0002", depth=1, parent_id="A-0001"
)
NODES = {
    "N-0001": ArtifactNode("N-0001", "A-0001", None, 0, "r.zip"),
    "N-0002": ArtifactNode("N-0002", "A-0002", "N-0001", 1, "r.zip > c.txt"),
    "N-0003": ArtifactNode("N-0003", "A-0002", "N-0001", 1, "r.zip > copy.txt", duplicate=True),
}


def ev(value, **kw):
    return Evidence(EvidenceForm.STRING, value, **kw)


def done(art, results, drafts=(), limit_events=()):
    return ArtifactDone(
        artifact=art,
        nodes=(),
        check_results=tuple(results),
        drafts=tuple(drafts),
        limit_events=tuple(limit_events),
    )


def res(cid, aid, status=CheckStatus.PASSED, reason=None, detail=None):
    return CheckResult(cid, aid, status, skip_reason=reason, detail=detail)


def run(catalog, dones, *, cmb=(), artifacts=None, **kw):
    arts = artifacts or {"A-0001": ROOT, "A-0002": CHILD}
    return aggregate(
        AggregateInput(
            catalog=catalog,
            correlation_checks=cmb,
            artifacts=arts,
            nodes=NODES,
            done=dones,
            settings=ScanSettings(),
            limits=Limits(),
            **kw,
        )
    )


def test_merge_dedup_evidence_and_severity():
    cat = (meta("AAA-001"),)
    drafts = [
        DraftRecord(
            "AAA-001", "A-0002", FindingDraft(evidence=(ev("x  Y", offsets=(5,)), ev("z")))
        ),
        DraftRecord(
            "AAA-001",
            "A-0002",
            FindingDraft(
                evidence=(ev("X y", offsets=(1,), raises_severity=True),),
                severity=Severity.HIGH,
                severity_reason="because",
            ),
        ),
    ]
    out = run(
        cat,
        {
            "A-0001": done(ROOT, [res("AAA-001", "A-0001")]),
            "A-0002": done(CHILD, [res("AAA-001", "A-0002", CheckStatus.HIT)], drafts),
        },
    )
    (f,) = out.findings
    assert f.id == "F-0001" and f.severity is Severity.HIGH and f.severity_base is Severity.MEDIUM
    assert f.severity_reason == "because" and "Severity raised: because." in f.description
    assert [e.value for e in f.evidence] == ["x  Y", "z"]
    assert f.evidence[0].occurrences == 2 and f.evidence[0].offsets == (5, 1)
    assert f.evidence[0].raises_severity and f.evidence_total == 2
    assert f.artifact_paths == ("r.zip > c.txt", "r.zip > copy.txt")
    assert f.tags[:2] == ("aaa", "structure")
    hit = next(r for r in out.check_results if r.status is CheckStatus.HIT)
    assert hit.finding_ids == ("F-0001",)


def test_severity_override_is_absolute():
    cat = (meta("AAA-001"),)
    drafts = [DraftRecord("AAA-001", "A-0001", FindingDraft(evidence=(ev("a"),)))]
    out = run(
        cat,
        {
            "A-0001": done(ROOT, [res("AAA-001", "A-0001", CheckStatus.HIT)], drafts),
            "A-0002": done(CHILD, [res("AAA-001", "A-0002")]),
        },
        severity_overrides={"AAA-001": "info"},
    )
    assert out.findings[0].severity is Severity.INFO
    assert out.findings[0].severity_base is Severity.INFO
    assert out.finding_stats.risk_relevant == 0


def test_suppression_partial_and_full():
    cat = (meta("GEN-001"), meta("OFF-001", suppresses=("GEN-001",)))
    d_root = [
        DraftRecord("GEN-001", "A-0001", FindingDraft(evidence=(ev("ms-msdt:x"), ev("other")))),
        DraftRecord("OFF-001", "A-0001", FindingDraft(evidence=(ev("MS-MSDT:x"),))),
    ]
    d_child = [
        DraftRecord("GEN-001", "A-0002", FindingDraft(evidence=(ev("dup"),))),
        DraftRecord("OFF-001", "A-0002", FindingDraft(evidence=(ev("DUP"),))),
    ]
    hit = CheckStatus.HIT
    out = run(
        cat,
        {
            "A-0001": done(
                ROOT, [res("GEN-001", "A-0001", hit), res("OFF-001", "A-0001", hit)], d_root
            ),
            "A-0002": done(
                CHILD, [res("GEN-001", "A-0002", hit), res("OFF-001", "A-0002", hit)], d_child
            ),
        },
    )
    by = {(f.check_id, f.artifact_id): f for f in out.findings}
    assert [e.value for e in by[("GEN-001", "A-0001")].evidence] == ["other"]
    assert by[("GEN-001", "A-0001")].suppressed_by is None
    assert by[("GEN-001", "A-0002")].suppressed_by == "OFF-001"
    assert out.finding_stats.total == 3 and out.finding_stats.suppressed == 1
    # K9: the suppressed check stays HIT and is still counted as evaluated
    assert out.check_stats.hit == 4


def test_missing_pairs_are_synthesised_and_invariant_holds():
    cat = (meta("AAA-001"), meta("PEX-001", types=("pe_group",)))
    out = run(
        cat,
        {
            "A-0001": done(
                ROOT,
                [res("AAA-001", "A-0001"), res("PEX-001", "A-0001", CheckStatus.NOT_APPLICABLE)],
            )
        },
    )
    child = {r.check_id: r for r in out.check_results if r.artifact_id == "A-0002"}
    assert child["AAA-001"].skip_reason is SkipReason.TIMEOUT
    assert child["AAA-001"].detail == "worker terminated"
    assert child["PEX-001"].status is CheckStatus.NOT_APPLICABLE
    s = out.check_stats
    assert s.invariant_holds() and s.registered_checks * s.artifacts == 4
    assert out.analysis_incomplete and "timeout:A-0002" in out.incomplete_reasons


def test_untrusted_records_dropped_with_warning():
    cat = (meta("AAA-001"),)
    bogus = [
        res("AAA-001", "A-0001"),
        res("AAA-001", "A-0001", CheckStatus.HIT),
        res("ZZZ-999", "A-0001"),
        res("AAA-001", "A-0002"),
    ]
    out = run(cat, {"A-0001": done(ROOT, bogus), "A-0002": done(CHILD, [res("AAA-001", "A-0002")])})
    assert out.check_stats.invariant_holds()
    assert "ipc_dropped_records:3" in out.warnings


def test_correlation_runs_per_artifact_and_rewrites_refs():
    reg = CheckRegistry()

    @check(
        registry=reg,
        id="CMB-900",
        title="chain",
        description="d",
        recommendation="r",
        applies_to=("*",),
        root_only=True,
        scope=CheckScope.CORRELATION,
        default_severity=Severity.CRITICAL,
        score_category=ScoreCategory.DELIVERY,
        checklist_ref="1",
    )
    def chain(ctx):
        found = ctx.active("AAA-001", artifact_ids=ctx.subtree())
        return CheckOutcome.hit(ctx.cite(*found)) if found else CheckOutcome.passed()

    @check(
        registry=reg,
        id="CMB-901",
        title="broken",
        description="d",
        recommendation="r",
        applies_to=("*",),
        scope=CheckScope.CORRELATION,
        default_severity=Severity.LOW,
        score_category=ScoreCategory.DELIVERY,
        checklist_ref="1",
    )
    def broken(ctx):
        raise ValueError("x")

    cat = (meta("AAA-001"),)
    drafts = [DraftRecord("AAA-001", "A-0002", FindingDraft(evidence=(ev("a"),)))]
    out = run(
        cat,
        {
            "A-0001": done(ROOT, [res("AAA-001", "A-0001")]),
            "A-0002": done(CHILD, [res("AAA-001", "A-0002", CheckStatus.HIT)], drafts),
        },
        cmb=reg.all(scope=CheckScope.CORRELATION),
    )
    assert out.check_stats.registered_checks == 3
    assert out.check_stats.invariant_holds() and out.check_stats.error == 2
    cmb = next(f for f in out.findings if f.check_id == "CMB-900")
    assert cmb.id == "F-0001"  # depth 0 sorts first (ADR-16)
    assert [e.value for e in cmb.evidence] == ["F-0002"]
    na = [r for r in out.check_results if r.check_id == "CMB-900" and r.artifact_id == "A-0002"]
    assert na[0].status is CheckStatus.NOT_APPLICABLE


def test_disabled_correlation_check_is_skipped():
    reg = CheckRegistry()

    @check(
        registry=reg,
        id="CMB-902",
        title="t",
        description="d",
        recommendation="r",
        applies_to=("*",),
        scope=CheckScope.CORRELATION,
        default_severity=Severity.LOW,
        score_category=ScoreCategory.DELIVERY,
        checklist_ref="1",
    )
    def c(ctx):
        return CheckOutcome.passed()

    out = run(
        (),
        {"A-0001": done(ROOT, []), "A-0002": done(CHILD, [])},
        cmb=reg.all(scope=CheckScope.CORRELATION),
        is_enabled=lambda spec: False,
    )
    assert {r.skip_reason for r in out.check_results} == {SkipReason.DISABLED_BY_CONFIG}


def test_iocs_allowlist_and_limit_events():
    cat = (meta("AAA-001"),)
    evs = (
        Evidence(EvidenceForm.PATTERN, "http://evil.invalid/a", pattern_id="ioc.url"),
        Evidence(EvidenceForm.PATTERN, "http://ok.example/a", pattern_id="IOC_URL_01"),
        Evidence(EvidenceForm.PATTERN, "1.2.3.4", pattern_id="PS_DL_01"),
    )
    drafts = [DraftRecord("AAA-001", "A-0001", FindingDraft(evidence=evs))]
    limit = LimitEvent(LimitName.DEPTH, 8, 9, "A-0001")
    out = aggregate(
        AggregateInput(
            catalog=cat,
            correlation_checks=(),
            artifacts={"A-0001": ROOT},
            nodes={"N-0001": NODES["N-0001"]},
            done={
                "A-0001": done(ROOT, [res("AAA-001", "A-0001", CheckStatus.HIT)], drafts, [limit])
            },
            settings=ScanSettings(ioc_allowlist=("example",)),
            limits=Limits(),
        )
    )
    assert [i.value for i in out.iocs] == ["http://evil.invalid/a"]
    assert out.iocs[0].finding_ids == ("F-0001",)
    assert out.limit_events == (limit,)
    assert "limit:depth:A-0001" in out.incomplete_reasons


def test_findings_cap():
    cat = tuple(meta(f"AAA-00{i}") for i in range(1, 4))
    hit = CheckStatus.HIT
    drafts = [DraftRecord(m.id, "A-0001", FindingDraft(evidence=(ev(m.id),))) for m in cat]
    out = aggregate(
        AggregateInput(
            catalog=cat,
            correlation_checks=(),
            artifacts={"A-0001": ROOT},
            nodes={"N-0001": NODES["N-0001"]},
            done={"A-0001": done(ROOT, [res(m.id, "A-0001", hit) for m in cat], drafts)},
            settings=ScanSettings(),
            limits=Limits(max_findings_per_root=2),
        )
    )
    assert len(out.findings) == 2
    assert out.limit_events[0].limit is LimitName.FINDINGS


def test_compute_scan_stats_detects_missing_pair():
    from malscope.pipeline.stats import compute_scan_stats

    with pytest.raises(CountingInvariantError):
        compute_scan_stats(
            [res("A-001", "A-0001")],
            registered_checks=2,
            artifact_ids=["A-0001"],
            artifact_paths={},
            artifact_types={},
        )


def test_helpers():
    assert normalize_value(" A\t b ") == "a b"
    assert ioc_kind("ioc.domain") == "domain" and ioc_kind("IOC_IPV4_02") == "ipv4"
    assert ioc_kind("ioc.nope") is None and ioc_kind(None) is None
