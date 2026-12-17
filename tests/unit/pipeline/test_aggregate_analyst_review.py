"""Aggregate regressions from docs/review/ANALYST_REVIEW.md (ANL-01, ANL-11, ANL-18, ANL-21)."""

from __future__ import annotations

from malscope.core.check import CheckMeta, CheckSpec
from malscope.core.context import ScanSettings
from malscope.core.enums import CheckStatus, EvidenceForm, ScoreCategory, Severity
from malscope.core.filetypes import FileType
from malscope.core.models import ArtifactNode, CheckResult, Evidence, FindingDraft
from malscope.pipeline.aggregate import AggregateInput, aggregate
from malscope.safety.limits import Limits
from malscope.testing import make_artifact
from malscope.worker.protocol import ArtifactDone, DraftRecord

ROOT = make_artifact(FileType.HTML, b"root", name="p.html")
CHILD = make_artifact(
    FileType.HTML_SCRIPT,
    b"child",
    name="script0.js",
    artifact_id="A-0002",
    depth=1,
    parent_id="A-0001",
)
NODES = {
    "N-0001": ArtifactNode("N-0001", "A-0001", None, 0, "p.html"),
    "N-0002": ArtifactNode("N-0002", "A-0002", "N-0001", 1, "p.html > script0.js"),
}
HIT = CheckStatus.HIT


def meta(cid: str, *, sev: Severity = Severity.HIGH, suppresses=(), fp=None) -> CheckMeta:
    spec = CheckSpec(
        id=cid,
        title=f"{cid} title",
        description="d",
        applies_to=("*",),
        default_severity=sev,
        score_category=ScoreCategory.CAPABILITY,
        checklist_ref="1",
        recommendation="r",
        suppresses=suppresses,
        severity_rationale=f"{sev.value} - why",
        fp_note=fp,
    )
    return CheckMeta.from_spec(spec)


def ev(value: str, **kw) -> Evidence:  # type: ignore[no-untyped-def]
    return Evidence(EvidenceForm.STRING, value, **kw)


def run(catalog, drafts_root=(), drafts_child=()):  # type: ignore[no-untyped-def]
    def done(art, drafts):  # type: ignore[no-untyped-def]
        hits = {d.check_id for d in drafts}
        results = tuple(
            CheckResult(m.id, art.id, HIT if m.id in hits else CheckStatus.PASSED) for m in catalog
        )
        return ArtifactDone(
            artifact=art, nodes=(), check_results=results, drafts=tuple(drafts), limit_events=()
        )

    return aggregate(
        AggregateInput(
            catalog=catalog,
            correlation_checks=(),
            artifacts={"A-0001": ROOT, "A-0002": CHILD},
            nodes=NODES,
            done={"A-0001": done(ROOT, drafts_root), "A-0002": done(CHILD, drafts_child)},
            settings=ScanSettings(),
            limits=Limits(),
        )
    )


def _by(out):  # type: ignore[no-untyped-def]
    return {(f.check_id, f.artifact_id): f for f in out.findings}


def test_anl11_member_echo_points_at_the_member_finding() -> None:
    cat = (meta("HTM-001"),)
    shared = FindingDraft(evidence=(ev("new Blob("),))
    out = run(
        cat, [DraftRecord("HTM-001", "A-0001", shared)], [DraftRecord("HTM-001", "A-0002", shared)]
    )
    by = _by(out)
    child = by[("HTM-001", "A-0002")]
    assert by[("HTM-001", "A-0001")].suppressed_by == child.id  # not "HTM-001"
    assert out.finding_stats.suppressed == 1


def test_anl11_raised_severity_moves_with_the_echoed_evidence() -> None:
    """ClickFix: the command lives in the script; the page keeps its lure text at base."""
    cat = (meta("HTM-003"),)
    page = FindingDraft(
        evidence=(ev("powershell", raises_severity=True), ev("Verify you are human")),
        severity=Severity.CRITICAL,
        severity_reason="clipboard value is an OS command",
    )
    script = FindingDraft(
        evidence=(ev("powershell", raises_severity=True),),
        severity=Severity.CRITICAL,
        severity_reason="clipboard value is an OS command",
    )
    out = run(
        cat, [DraftRecord("HTM-003", "A-0001", page)], [DraftRecord("HTM-003", "A-0002", script)]
    )
    by = _by(out)
    parent = by[("HTM-003", "A-0001")]
    assert parent.counts and parent.severity is Severity.HIGH and parent.severity_reason is None
    assert [e.value for e in parent.evidence] == ["Verify you are human"]
    assert by[("HTM-003", "A-0002")].severity is Severity.CRITICAL


def test_anl18_containment_suppression_for_str_family() -> None:
    cat = (
        meta("LNK-004", suppresses=("STR-010", "STR-009")),
        meta("STR-010", sev=Severity.MEDIUM),
        meta("STR-009", sev=Severity.MEDIUM),
    )
    drafts = [
        DraftRecord(
            "LNK-004", "A-0001", FindingDraft(evidence=(ev("LNK.ICON_LOCATION=\\\\h\\i.ico"),))
        ),
        DraftRecord("STR-010", "A-0001", FindingDraft(evidence=(ev("\\\\h\\i.ico`"),))),
        DraftRecord("STR-009", "A-0001", FindingDraft(evidence=(ev("mhtml:"), ev("ms-msdt:")))),
    ]
    by = _by(run(cat, drafts))
    assert by[("STR-010", "A-0001")].suppressed_by == "LNK-004"
    assert by[("STR-009", "A-0001")].suppressed_by is None  # no shared value


def test_anl18_short_values_never_match_by_containment() -> None:
    cat = (meta("WIN-001", suppresses=("STR-010",)), meta("STR-010", sev=Severity.MEDIUM))
    drafts = [
        DraftRecord("WIN-001", "A-0001", FindingDraft(evidence=(ev("URL=file://x/abc"),))),
        DraftRecord("STR-010", "A-0001", FindingDraft(evidence=(ev("abc"),))),
    ]
    assert _by(run(cat, drafts))[("STR-010", "A-0001")].suppressed_by is None


def test_anl01_anl21_finding_carries_confidence_source_and_notes() -> None:
    cat = (meta("OFF-002", fp="medium - corporate macros"),)
    derived = FindingDraft(evidence=(ev("Sub AutoOpen"),))
    out = run(cat, [DraftRecord("OFF-002", "A-0001", derived)])
    f = out.findings[0]
    assert f.confidence_source == "derived"
    assert f.fp_note == "medium - corporate macros" and f.severity_rationale == "high - why"
