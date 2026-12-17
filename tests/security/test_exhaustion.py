"""Parser resource exhaustion must never erase evidence (SEC-17, SECBUG-02/06/10/14).

Unit-level proofs of the fail-closed aggregate rules plus end-to-end runs with
the stub plugins (``HANG-ANALYZE`` sleeps inside an analyzer, like a padded
document that drives a parser into the per-artifact watchdog).
"""

from __future__ import annotations

from malscope.core.check import CheckMeta, CheckSpec
from malscope.core.context import ScanSettings
from malscope.core.enums import CheckStatus, LimitName, ScoreCategory, Severity, SkipReason
from malscope.core.filetypes import FileType
from malscope.core.models import ArtifactNode, CheckResult, LimitEvent
from malscope.pipeline.aggregate import EXHAUSTION_CHECK, AggregateInput, aggregate
from malscope.safety.limits import Limits
from malscope.scoring.deterministic import DeterministicScorer
from malscope.testing import make_artifact
from malscope.worker.protocol import ArtifactDone

ROOT = make_artifact(FileType.PDF, b"%PDF-1.4", name="padded.pdf")
NODES = {"N-0001": ArtifactNode("N-0001", "A-0001", None, 0, "padded.pdf")}


def _meta(cid: str, sev: Severity = Severity.INFO) -> CheckMeta:
    return CheckMeta.from_spec(
        CheckSpec(
            id=cid,
            title=f"{cid} title",
            description="d",
            applies_to=("*",),
            default_severity=sev,
            score_category=ScoreCategory.META,
            checklist_ref="1",
            recommendation="r",
        )
    )


def _aggregate(*, done=None, **kw):
    return aggregate(
        AggregateInput(
            catalog=(_meta(EXHAUSTION_CHECK), _meta("PDF-001", Severity.HIGH)),
            correlation_checks=(),
            artifacts={"A-0001": ROOT},
            nodes=NODES,
            done=done or {},
            settings=ScanSettings(),
            limits=Limits(),
            **kw,
        )
    )


def test_watchdog_kill_becomes_counted_high_finding():
    agg = _aggregate(
        exhausted={"A-0001": "artifact_watchdog:analyze"},
        extra_incomplete_reasons=("artifact_watchdog:A-0001:analyze",),
    )
    found = [f for f in agg.findings if f.check_id == EXHAUSTION_CHECK]
    assert len(found) == 1 and found[0].counts
    assert found[0].severity is Severity.HIGH
    assert "evasion" in found[0].title
    assert agg.analysis_incomplete
    score = DeterministicScorer().score(agg.findings, agg.check_stats, analysis_incomplete=True)
    assert score.score >= 20 and score.verdict.value == "suspicious"


def test_exhaustion_finding_never_lowers_existing_evidence():
    done = ArtifactDone(
        artifact=ROOT,
        nodes=(),
        check_results=(
            CheckResult(
                "PDF-001",
                "A-0001",
                CheckStatus.SKIPPED,
                skip_reason=SkipReason.TIMEOUT,
                detail="artifact time budget",
            ),
            CheckResult(EXHAUSTION_CHECK, "A-0001", CheckStatus.PASSED),
        ),
        drafts=(),
        limit_events=(LimitEvent(LimitName.ARTIFACT_TIMEOUT, 120, 120, "A-0001", "cut"),),
    )
    agg = _aggregate(done={"A-0001": done})
    assert [f.check_id for f in agg.findings] == [EXHAUSTION_CHECK]
    assert "limit:artifact_timeout:A-0001" in agg.incomplete_reasons


def test_check_error_is_incomplete():
    done = ArtifactDone(
        artifact=ROOT,
        nodes=(),
        check_results=(CheckResult("PDF-001", "A-0001", CheckStatus.ERROR, detail="TypeError"),),
        drafts=(),
    )
    agg = _aggregate(done={"A-0001": done})
    assert "check_error:PDF-001@A-0001" in agg.incomplete_reasons


def test_without_gen022_in_catalog_a_warning_is_left():
    agg = aggregate(
        AggregateInput(
            catalog=(_meta("PDF-001"),),
            correlation_checks=(),
            artifacts={"A-0001": ROOT},
            nodes=NODES,
            done={},
            settings=ScanSettings(),
            limits=Limits(),
            exhausted={"A-0001": "worker_fatal:analyze"},
        )
    )
    assert "exhaustion_finding_unavailable" in agg.warnings
