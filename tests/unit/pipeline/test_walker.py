"""Walker: BFS tree, dedup, cycles, SEC-13 limits and resume behaviour."""

from __future__ import annotations

from dataclasses import dataclass

from malscope.core import CheckOutcome, check
from malscope.core.context import ByteView, ScanSettings
from malscope.core.enums import (
    FindingConfidence,
    LimitName,
    LocationKind,
    ScoreCategory,
    Severity,
    SkipReason,
)
from malscope.core.errors import BudgetExceeded
from malscope.core.filetypes import FileType
from malscope.core.models import ExtractionRecord, LimitEvent, Location, TypeInfo
from malscope.core.registry import CheckRegistry
from malscope.pipeline.engine import CheckEngine, EngineConfig
from malscope.pipeline.walker import (
    ResumeState,
    RootInput,
    Walker,
    claimed_extension,
    fallback_detect,
)
from malscope.safety.limits import Budget, Limits
from malscope.safety.regexes import PatternRegistry

SEP = b"\x00|\x00"


def box(*children: bytes) -> bytes:
    """Container: b'BOX' + children separated by SEP."""
    return b"BOX" + SEP.join(children)


@dataclass
class Child:
    record: ExtractionRecord
    name_display: str
    data: bytes
    type_hint: FileType | None = None


def detect(data, name, hint, budget):
    real = FileType.ZIP if data.head(3) == b"BOX" else FileType.TEXT
    return TypeInfo(
        real_type=real, confidence=FindingConfidence.HIGH, claimed_extension=claimed_extension(name)
    )


class Source:
    def __init__(self, fail=False, limit_event=False):
        self.fail = fail
        self.limit_event = limit_event

    def for_artifact(self, artifact, data, models):
        if artifact.real_type is not FileType.ZIP:
            return ()

        def run():
            if self.limit_event:
                yield LimitEvent(LimitName.COMPRESSION_RATIO, 100, 500)
            parts = data.read(3, data.size).split(SEP)
            for i, part in enumerate(parts):
                if self.fail and i == 1:
                    raise RuntimeError("corrupt entry")
                rec = ExtractionRecord(
                    "box", "1", Location(LocationKind.ARCHIVE_ENTRY, path=f"e{i}")
                )
                yield Child(rec, f"e{i}.bin", part)

        return (("box", run),)


class Emitter:
    """Collects walker events."""

    def __init__(self):
        self.events = []
        self.started_events = []
        self.dones = []

    def discovered(self, artifact, node):
        self.events.append(("disc", artifact, node))

    def started(self, artifact_id, phase):
        self.started_events.append((artifact_id, phase))

    def done(self, done):
        self.dones.append(done)


def _walk(data, *, limits=None, resume=None, source=None, budget=None):
    reg = CheckRegistry()

    @check(
        registry=reg,
        id="TST-200",
        title="t",
        description="d",
        recommendation="r",
        applies_to=("*",),
        default_severity=Severity.LOW,
        score_category=ScoreCategory.META,
        checklist_ref="1",
    )
    def ok(ctx):
        return CheckOutcome.passed()

    lim = limits or Limits()
    bud = budget or Budget(lim)
    engine = CheckEngine(reg, EngineConfig(lim, ScanSettings(), PatternRegistry()), bud)
    em = Emitter()
    walker = Walker(
        engine=engine,
        detect=detect,
        extractors=source or Source(),
        analyzers={},
        limits=lim,
        budget=bud,
        emitter=em,
        resume=resume,
    )
    result = walker.run(RootInput(ByteView(data), "root.box"))
    return result, em


def nodes(em):
    out = {e[2].node_id: e[2] for e in em.events}
    for d in em.dones:
        out.update({n.node_id: n for n in d.nodes})
    return out


def test_bfs_ids_tree_paths_and_phases():
    data = box(b"a", box(b"b"), b"c")
    result, em = _walk(data)
    assert not result.dirty and result.processed == 5
    arts = [e[1].id for e in em.events]
    assert arts == ["A-0001", "A-0002", "A-0003", "A-0004", "A-0005"]
    tree = nodes(em)
    assert tree["N-0005"].path == "root.box > e1.bin > e0.bin"
    assert tree["N-0005"].depth == 2 and tree["N-0005"].parent_node_id == "N-0003"
    assert [d.artifact.id for d in em.dones] == arts
    assert em.started_events[:3] == [
        ("A-0001", "analyze"),
        ("A-0001", "extract"),
        ("A-0001", "checks"),
    ]
    assert all(len(d.check_results) == 1 for d in em.dones)


def test_duplicate_content_analysed_once():
    _, em = _walk(box(b"same", b"same"))
    dup = [e[2] for e in em.events if e[2].duplicate]
    assert len(dup) == 1 and dup[0].artifact_id == "A-0002"
    assert len(em.dones) == 2


def test_cycle_detected_not_requeued():
    inner = box(b"x")
    # a child equal to its ancestor (the root itself)
    root = box(b"x")
    _, em = _walk(box(inner, inner))
    assert len(em.dones) == 3
    result, em = _walk(root)
    assert result.processed == 2

    # Build a real cycle: container whose child is identical to the container
    class SelfSource(Source):
        def for_artifact(self, artifact, data, models):
            if artifact.real_type is not FileType.ZIP:
                return ()
            rec = ExtractionRecord("box", "1", Location(LocationKind.ARCHIVE_ENTRY, path="self"))
            return (("box", lambda: iter([Child(rec, "self.box", data.read(0, data.size))])),)

    result, em = _walk(root, source=SelfSource())
    cyc = [e[2] for e in em.events if e[2].cycle]
    assert len(cyc) == 1 and cyc[0].artifact_id == "A-0001"
    assert result.processed == 1


def test_depth_limit_records_not_analyzed_node_and_limit_event():
    data = b"leaf"
    for _ in range(5):
        data = box(data)
    result, em = _walk(data, limits=Limits(max_depth=2))
    assert result.processed == 3  # depth 0, 1, 2
    tree = nodes(em)
    stopped = [n for n in tree.values() if n.not_analyzed_reason is SkipReason.LIMIT_REACHED]
    assert len(stopped) == 1 and stopped[0].artifact_id == "" and stopped[0].depth == 3
    events = [e for d in em.dones for e in d.limit_events]
    assert [e.limit for e in events] == [LimitName.DEPTH]


def test_children_per_artifact_limit():
    _, em = _walk(box(b"1", b"2", b"3", b"4"), limits=Limits(max_children_per_artifact=2))
    assert len(em.dones) == 3
    assert em.dones[0].limit_events[0].limit is LimitName.CHILDREN_PER_ARTIFACT


def test_artifacts_per_root_limit_stops_extraction():
    _, em = _walk(box(b"1", b"2", b"3"), limits=Limits(max_artifacts_per_root=2))
    assert len(em.dones) == 2
    assert any(e.limit is LimitName.ARTIFACTS_PER_ROOT for e in em.dones[0].limit_events)
    assert any(n.not_analyzed_reason is SkipReason.LIMIT_REACHED for n in em.dones[0].nodes)


def test_total_child_bytes_limit():
    _, em = _walk(box(b"x" * 10, b"y" * 10), limits=Limits(max_total_unpacked_bytes=15))
    assert len(em.dones) == 2
    assert any(e.limit is LimitName.TOTAL_UNPACKED_BYTES for e in em.dones[0].limit_events)


def test_entry_size_limit():
    _, em = _walk(box(b"x" * 10, b"y"), limits=Limits(max_entry_size=5))
    assert len(em.dones) == 2
    assert em.dones[0].limit_events[0].limit is LimitName.ENTRY_SIZE


def test_root_deadline_skips_checks_of_queued_artifacts():
    now = [0.0]
    lim = Limits(root_timeout_s=10)
    budget = Budget(lim, clock=lambda: now[0])

    class SlowSource(Source):
        def for_artifact(self, artifact, data, models):
            now[0] += 6
            return super().for_artifact(artifact, data, models)

    _, em = _walk(box(b"a", box(b"b")), limits=lim, budget=budget, source=SlowSource())
    statuses = [d.check_results[0].skip_reason for d in em.dones]
    assert SkipReason.TIMEOUT in statuses


def test_extractor_exception_becomes_parse_error_and_limit_events_propagate():
    _, em = _walk(box(b"a", b"b"), source=Source(fail=True, limit_event=True))
    import json

    feats = json.loads(em.dones[0].features_json)
    assert feats["parse_errors"] == {"extractor:box": "RuntimeError: corrupt entry"}
    ev = em.dones[0].limit_events[0]
    assert ev.limit is LimitName.COMPRESSION_RATIO and ev.artifact_id == "A-0001"
    assert len(em.dones) == 2


def test_extractor_budget_exceeded_stops_all_extraction():
    class BombSource(Source):
        def for_artifact(self, artifact, data, models):
            def run():
                raise BudgetExceeded(LimitName.TOTAL_UNPACKED_BYTES, "bomb")
                yield

            return (("bomb", run),) if artifact.real_type is FileType.ZIP else ()

    _, em = _walk(box(b"a"), source=BombSource())
    assert em.dones[0].limit_events[0].limit is LimitName.TOTAL_UNPACKED_BYTES


def test_resume_completed_and_poisoned():
    data = box(b"a", box(b"b"))
    _, first = _walk(data)
    ids = {e[1].sha256: e[1].id for e in first.events}
    node_keys = {"root": "N-0001", "N-0001#0": "N-0002", "N-0001#1": "N-0003", "N-0003#0": "N-0004"}
    root_sha = first.dones[0].artifact.sha256
    inner_sha = first.dones[2].artifact.sha256
    resume = ResumeState(
        known_artifact_ids=ids,
        known_node_ids=node_keys,
        completed_sha256=frozenset({root_sha}),
        poisoned={inner_sha: "extract"},
    )
    _, em = _walk(data, resume=resume)
    done_ids = [d.artifact.id for d in em.dones]
    assert "A-0001" not in done_ids  # completed: no re-check
    inner = next(d for d in em.dones if d.artifact.id == "A-0003")
    # SECBUG-02: an extract-poisoned artifact keeps its checks (degraded re-run)
    assert all(r.skip_reason is None for r in inner.check_results)
    assert inner.nodes[0].not_analyzed_reason is SkipReason.TIMEOUT
    assert "A-0004" not in done_ids  # children of an extract-poisoned artifact are not extracted
    assert {e[2].node_id for e in em.events} <= {"N-0001", "N-0002", "N-0003"}


def _poisoned_root(phase):
    data = b"plain text"
    _, first = _walk(data)
    resume = ResumeState(poisoned={first.dones[0].artifact.sha256: phase})
    _, em = _walk(data, resume=resume)
    return em


def test_analyze_poisoned_runs_model_free_checks_without_analyzers():
    """SECBUG-02: no analyze phase again, but model-free checks still produce results."""
    em = _poisoned_root("analyze")
    assert ("A-0001", "analyze") not in em.started_events
    assert [r.status.value for r in em.dones[0].check_results] == ["passed"]


def test_quarantined_models_raise_timeout():
    import pytest

    from malscope.core.errors import ModelUnavailable
    from malscope.core.modelkeys import PE
    from malscope.pipeline.walker import QuarantinedModels

    with pytest.raises(ModelUnavailable) as err:
        QuarantinedModels().get(PE)
    assert err.value.skip_reason is SkipReason.TIMEOUT


def test_checks_or_all_poisoned_skips_every_check():
    for phase in ("checks", "all"):
        em = _poisoned_root(phase)
        assert all(r.skip_reason is SkipReason.TIMEOUT for r in em.dones[0].check_results)


def test_fallback_detect_and_claimed_extension():
    info = fallback_detect(ByteView(b""), "Invoice.PDF.exe", None, Budget(Limits()))
    assert info.real_type is FileType.UNKNOWN and info.claimed_extension == ".exe"
    assert claimed_extension("noext") is None and claimed_extension(".bashrc") is None


def test_detector_exception_is_contained():
    def bad(*_):
        raise RuntimeError("x")

    reg = CheckRegistry()
    lim = Limits()
    bud = Budget(lim)
    em = Emitter()
    w = Walker(
        engine=CheckEngine(reg, EngineConfig(lim, ScanSettings(), PatternRegistry()), bud),
        detect=bad,
        extractors=Source(),
        analyzers={},
        limits=lim,
        budget=bud,
        emitter=em,
    )
    w.run(RootInput(ByteView(b"data"), "x"))
    art = em.events[0][1]
    assert art.real_type is FileType.UNKNOWN
    assert art.type_info.reasons == ("typedetect_error:RuntimeError",)
    assert em.dones[0].check_results == ()  # empty registry: zero checks, zero results
