"""Hand-built ScoringInput / Report objects for WP-5 tests (no pipeline needed).

All data is synthetic and harmless: hosts use ``.invalid`` / ``.example``,
IPs come from documentation or private ranges, no real malware content.
"""

from __future__ import annotations

import hashlib
from collections.abc import Iterable, Sequence

from malscope.core.enums import (
    AIStatus,
    CheckStatus,
    EvidenceForm,
    EvidenceKind,
    FinalScoreSource,
    FindingConfidence,
    RiskLevel,
    ScoreCategory,
    ScoreConfidence,
    Severity,
    SkipReason,
    Verdict,
)
from malscope.core.filetypes import FileType
from malscope.core.models import (
    IOC,
    REPORT_SCHEMA_VERSION,
    AIScoreResult,
    Artifact,
    ArtifactNode,
    CheckResult,
    Evidence,
    Finding,
    Hashes,
    Report,
    ScanStats,
    ScoreResult,
    ScoringResult,
    TargetInfo,
    ToolInfo,
    TypeInfo,
)
from malscope.scoring.api import ScoringInput

ROOT_SHA = hashlib.sha256(b"malscope-test-root").hexdigest()


def artifact(
    aid: str = "A-0001",
    *,
    name: str = "invoice.zip",
    real_type: FileType = FileType.ZIP,
    depth: int = 0,
    parent: str | None = None,
) -> Artifact:
    sha = hashlib.sha256(aid.encode() + name.encode()).hexdigest() if aid != "A-0001" else ROOT_SHA
    ext = "." + name.rsplit(".", 1)[-1] if "." in name else None
    return Artifact(
        id=aid,
        hashes=Hashes(sha256=sha, md5="0" * 32, sha1="0" * 40),
        size=1234,
        type_info=TypeInfo(
            real_type=real_type, confidence=FindingConfidence.HIGH, claimed_extension=ext
        ),
        name_display=name,
        depth=depth,
        parent_id=parent,
    )


def finding(
    fid: str = "F-0001",
    check_id: str = "SCR-005",
    *,
    severity: Severity = Severity.HIGH,
    category: ScoreCategory = ScoreCategory.CAPABILITY,
    kind: EvidenceKind = EvidenceKind.STATIC_STRUCTURE,
    confidence: FindingConfidence = FindingConfidence.HIGH,
    evidence: Sequence[str] = ("powershell -enc ...",),
    form: EvidenceForm = EvidenceForm.STRING,
    artifact_id: str = "A-0001",
    path: str = "invoice.zip",
    dedup_key: str | None = None,
    rule_ref: str | None = None,
    suppressed_by: str | None = None,
    title: str | None = None,
    attack: tuple[str, ...] = ("T1059.001",),
) -> Finding:
    return Finding(
        id=fid,
        check_id=check_id,
        check_version="1.0.0",
        title=title or f"Synthetic finding {check_id}",
        severity=severity,
        severity_base=severity,
        confidence=confidence,
        evidence_kind=kind,
        score_category=category,
        artifact_id=artifact_id,
        artifact_sha256=ROOT_SHA,
        artifact_paths=(path,),
        evidence=tuple(Evidence(form=form, value=v, kind=kind) for v in evidence),
        description="Synthetic description.",
        recommendation="Synthetic recommendation.",
        evidence_total=len(evidence),
        attack=attack,
        dedup_key=dedup_key,
        rule_ref=rule_ref,
        suppressed_by=suppressed_by,
    )


def stats(
    *,
    passed: int = 100,
    hit: int = 3,
    not_applicable: int = 50,
    skipped: int = 2,
    error: int = 0,
    registered: int | None = None,
    skipped_by_reason: dict[str, int] | None = None,
) -> ScanStats:
    total = passed + hit + not_applicable + skipped + error
    return ScanStats(
        registered_checks=registered or total,
        artifacts=1,
        passed=passed,
        hit=hit,
        not_applicable=not_applicable,
        skipped_total=skipped,
        error=error,
        skipped_by_reason=(
            skipped_by_reason
            if skipped_by_reason is not None
            else ({SkipReason.MISSING_DEPENDENCY.value: skipped} if skipped else {})
        ),
        missing_dependencies=("yara-python",) if skipped else (),
    )


def scoring_input(
    findings: Iterable[Finding] = (),
    *,
    artifacts: Sequence[Artifact] | None = None,
    tree: Sequence[ArtifactNode] | None = None,
    check_stats: ScanStats | None = None,
    incomplete: bool = False,
) -> ScoringInput:
    arts = tuple(artifacts) if artifacts is not None else (artifact(),)
    nodes = (
        tuple(tree)
        if tree is not None
        else tuple(
            ArtifactNode(
                node_id=f"N-{i + 1:04d}",
                artifact_id=a.id,
                parent_node_id=None if i == 0 else "N-0001",
                depth=a.depth,
                path=a.name_display if i == 0 else f"{arts[0].name_display} > {a.name_display}",
            )
            for i, a in enumerate(arts)
        )
    )
    return ScoringInput(
        run_id="run-test",
        root=arts[0],
        artifacts=arts,
        tree=nodes,
        findings=tuple(findings),
        check_stats=check_stats or stats(),
        analysis_incomplete=incomplete,
        incomplete_reasons=("limit_reached: depth",) if incomplete else (),
    )


def det_result(
    score: int = 50, *, floor: int = 0, floor_reason: tuple[str, ...] = ()
) -> ScoreResult:
    return ScoreResult(
        version="det-v1.0.0",
        score=score,
        raw_total=score,
        floor=floor,
        floor_reason=floor_reason,
        risk_level=RiskLevel.from_score(score),
        verdict=Verdict.SUSPICIOUS if score >= 20 else Verdict.LIKELY_BENIGN,
        confidence=ScoreConfidence.MODERATE,
        categories=(),
        contributions=(),
    )


def ai_ok(score: int, *, verdict: Verdict | None = None, injection: bool = False) -> AIScoreResult:
    if verdict is None:
        verdict = (
            Verdict.MALICIOUS
            if score >= 70
            else Verdict.SUSPICIOUS if score >= 20 else Verdict.LIKELY_BENIGN
        )
    return AIScoreResult(
        status=AIStatus.OK,
        provider="mock",
        model="mock-1",
        prompt_version="malscope-score-v1.0.0",
        score=score,
        verdict=verdict,
        confidence=ScoreConfidence.HIGH,
        rationale="ok",
        injection_observed=injection,
        attempts=1,
    )


def report(
    findings: Sequence[Finding] = (),
    *,
    scoring: ScoringResult | None = None,
    name: str = "invoice.zip",
    check_stats: ScanStats | None = None,
    iocs: Sequence[IOC] = (),
    incomplete: bool = False,
) -> Report:
    """Build a full Report; scoring defaults to the deterministic fallback via ScoringService."""
    from malscope.config.schema import MalscopeConfig
    from malscope.pipeline.stats import compute_finding_stats
    from malscope.scoring.decide import AIFlags
    from malscope.scoring.service import ScoringOptions, ScoringService

    root = artifact(name=name)
    st = check_stats or stats(hit=len({f.check_id for f in findings}) or 0)
    inp = scoring_input(findings, artifacts=(root,), check_stats=st, incomplete=incomplete)
    if scoring is None:
        svc = ScoringService(
            MalscopeConfig(), options=ScoringOptions(flags=AIFlags(no_ai=True)), environ={}
        )
        scoring = svc.score(inp)
    results = (
        CheckResult("GEN-001", root.id, CheckStatus.PASSED),
        CheckResult(
            "GEN-020", root.id, CheckStatus.SKIPPED, SkipReason.MISSING_DEPENDENCY, "yara-python"
        ),
    )
    return Report(
        schema_version=REPORT_SCHEMA_VERSION,
        run_id="run-test",
        tool=ToolInfo("0.1.0.dev0", "2026.10", "3.13.0", {"anthropic": None}, "c" * 64),
        target=TargetInfo(
            name_display=name,
            name_raw_b64="aW52b2ljZS56aXA=",
            size=root.size,
            sha256_before=root.sha256,
            sha256_after=root.sha256,
        ),
        started_at="2026-10-30T10:00:00Z",
        finished_at="2026-10-30T10:00:01Z",
        duration_ms=1000,
        artifacts=(root,),
        tree=inp.tree,
        check_results=results,
        findings=tuple(findings),
        check_stats=st,
        finding_stats=compute_finding_stats(findings),
        iocs=tuple(iocs),
        scoring=scoring,
        limits_effective={"max_depth": 8},
        analysis_incomplete=incomplete,
        incomplete_reasons=("limit_reached: depth",) if incomplete else (),
    )


__all__ = [
    "ROOT_SHA",
    "FinalScoreSource",
    "ai_ok",
    "artifact",
    "det_result",
    "finding",
    "report",
    "scoring_input",
    "stats",
]
