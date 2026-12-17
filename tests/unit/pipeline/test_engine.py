"""Engine status decision table (05_ARCHITECTURE 7.5): one test per row."""

from __future__ import annotations

import time

import pytest

from malscope.core import CheckOutcome, Evidence, FindingDraft, check
from malscope.core.context import ArtifactFeatures, ByteView, ScanSettings
from malscope.core.enums import (
    CheckStatus,
    EvidenceForm,
    LimitName,
    ScoreCategory,
    Severity,
    SkipReason,
)
from malscope.core.errors import BudgetExceeded, DependencyMissing, EncryptedContent, SkipCheck
from malscope.core.filetypes import FileType
from malscope.core.modelkeys import PE, TEXT
from malscope.core.models import ArtifactNode
from malscope.core.parsed import TextView
from malscope.core.registry import CheckRegistry
from malscope.pipeline.engine import CheckEngine, EngineConfig
from malscope.pipeline.jobconfig import make_enabled_predicate
from malscope.pipeline.models_provider import AnalyzerBinding, LazyModelProvider
from malscope.safety.limits import Budget, Limits
from malscope.safety.regexes import PatternRegistry
from malscope.testing import DictModelProvider, make_artifact

COMMON = {
    "description": "d",
    "recommendation": "r",
    "score_category": ScoreCategory.STRUCTURE,
    "checklist_ref": "1.0",
    "default_severity": Severity.MEDIUM,
}


def _engine(reg, *, limits=None, enable=(), disable=(), available=None, budget=None, clock=None):
    lim = limits or Limits()
    cfg = EngineConfig(
        limits=lim,
        settings=ScanSettings(),
        patterns=PatternRegistry(),
        is_enabled=make_enabled_predicate(enable, disable),
        available=available or (lambda name: name != "yara-python"),
    )
    kw = {"clock": clock} if clock else {}
    return CheckEngine(reg, cfg, budget or Budget(lim), **kw)


def _run(engine, real_type=FileType.TEXT, data=b"x", models=None, poisoned=False, is_root=True):
    art = make_artifact(
        real_type,
        data,
        parent_id=None if is_root else "A-0001",
        artifact_id="A-0001" if is_root else "A-0002",
    )
    node = ArtifactNode("N-0001", art.id, None, 0, "x")
    return engine.run_artifact(
        artifact=art,
        node=node,
        data=ByteView(data),
        features=ArtifactFeatures(),
        children=(),
        models=models or DictModelProvider({TEXT: TextView(text=data.decode())}),
        poisoned=poisoned,
    )


def _single(fn_body, **spec):
    reg = CheckRegistry()
    fields = {**COMMON, "applies_to": ("*",), **spec}

    @check(registry=reg, id="TST-100", title="t", **fields)
    def chk(ctx):
        return fn_body(ctx)

    return reg


def _status(run):
    (result,) = run.results
    return result


def test_row2_not_applicable():
    reg = _single(lambda ctx: CheckOutcome.passed(), applies_to=("pe_group",))
    assert _status(_run(_engine(reg))).status is CheckStatus.NOT_APPLICABLE


def test_row2_root_only_not_applicable_on_child():
    reg = _single(lambda ctx: CheckOutcome.passed(), root_only=True)
    assert _status(_run(_engine(reg), is_root=False)).status is CheckStatus.NOT_APPLICABLE
    assert _status(_run(_engine(reg), is_root=True)).status is CheckStatus.PASSED


def test_row3_disabled_by_config_glob_and_enable_list():
    reg = _single(lambda ctx: CheckOutcome.passed(), slug="TST.SAMPLE.X")
    r = _status(_run(_engine(reg, disable=("TST-*",))))
    assert (r.status, r.skip_reason) == (CheckStatus.SKIPPED, SkipReason.DISABLED_BY_CONFIG)
    r = _status(_run(_engine(reg, disable=("TST.SAMPLE.*",))))
    assert r.skip_reason is SkipReason.DISABLED_BY_CONFIG
    r = _status(_run(_engine(reg, enable=("PE-*",))))
    assert r.skip_reason is SkipReason.DISABLED_BY_CONFIG
    assert _status(_run(_engine(reg, enable=("TST-100",)))).status is CheckStatus.PASSED


def test_row4_missing_dependency_names_package():
    reg = _single(lambda ctx: CheckOutcome.passed(), requires=("yara-python",))
    r = _status(_run(_engine(reg)))
    assert (r.skip_reason, r.detail) == (SkipReason.MISSING_DEPENDENCY, "yara-python")


def test_row1_poisoned_artifact_is_timeout_but_static_rows_win():
    reg = CheckRegistry()

    @check(registry=reg, id="TST-101", title="t", applies_to=("*",), **COMMON)
    def a(ctx):
        raise AssertionError("must not run")

    @check(registry=reg, id="TST-102", title="t", applies_to=("pe_group",), **COMMON)
    def b(ctx):
        raise AssertionError("must not run")

    run = _run(_engine(reg), poisoned=True)
    by_id = {r.check_id: r for r in run.results}
    assert by_id["TST-101"].skip_reason is SkipReason.TIMEOUT
    assert by_id["TST-101"].detail == "artifact watchdog"
    assert by_id["TST-102"].status is CheckStatus.NOT_APPLICABLE


def test_row5_root_deadline_and_unpacked_bytes():
    reg = _single(lambda ctx: CheckOutcome.passed())
    now = [0.0]
    lim = Limits(root_timeout_s=1)
    budget = Budget(lim, clock=lambda: now[0])
    now[0] = 5.0
    r = _status(_run(_engine(reg, limits=lim, budget=budget)))
    assert r.skip_reason is SkipReason.TIMEOUT
    lim2 = Limits(max_total_unpacked_bytes=10)
    budget2 = Budget(lim2)
    budget2.unpacked_bytes = 11
    r = _status(_run(_engine(reg, limits=lim2, budget=budget2)))
    assert r.skip_reason is SkipReason.LIMIT_REACHED


@pytest.mark.parametrize(
    ("failure", "reason", "detail"),
    [
        (DependencyMissing("pe", "pefile"), SkipReason.MISSING_DEPENDENCY, "pefile"),
        (EncryptedContent("pe", "encrypted"), SkipReason.ENCRYPTED, "encrypted"),
    ],
)
def test_row6_model_failures(failure, reason, detail):
    reg = _single(lambda ctx: CheckOutcome.passed(), models=(PE,))
    r = _status(_run(_engine(reg), models=DictModelProvider(failures={PE: failure})))
    assert (r.status, r.skip_reason, r.detail) == (CheckStatus.SKIPPED, reason, detail)


def test_row6_parse_failed_via_lazy_provider_records_parse_error():
    reg = _single(lambda ctx: CheckOutcome.passed(), models=(PE,))

    def bad(*_):
        raise ValueError("bad header")

    art = make_artifact(FileType.PE_EXE, b"MZ")
    provider = LazyModelProvider(
        art,
        ByteView(b"MZ"),
        {"pe": AnalyzerBinding("pe", frozenset({FileType.PE_EXE}), (), bad)},
        Limits(),
        Budget(Limits()),
    )
    r = _status(_run(_engine(reg), real_type=FileType.PE_EXE, models=provider))
    assert r.skip_reason is SkipReason.PARSE_FAILED
    assert provider.parse_errors == {"pe": "ValueError: bad header"}


def test_row6_model_not_applicable_and_no_analyzer():
    reg = _single(lambda ctx: CheckOutcome.passed(), models=(PE,))
    art = make_artifact(FileType.TEXT, b"x")
    binding = AnalyzerBinding("pe", frozenset({FileType.PE_EXE}), (), lambda *a: None)
    provider = LazyModelProvider(art, ByteView(b"x"), {"pe": binding}, Limits(), Budget(Limits()))
    assert _status(_run(_engine(reg), models=provider)).status is CheckStatus.NOT_APPLICABLE
    provider = LazyModelProvider(art, ByteView(b"x"), {}, Limits(), Budget(Limits()))
    r = _status(_run(_engine(reg), models=provider))
    assert r.skip_reason is SkipReason.MISSING_DEPENDENCY


def test_row6_model_budget_exceeded_is_limit_reached():
    reg = _single(lambda ctx: CheckOutcome.passed(), models=(PE,))

    def bomb(*_):
        raise BudgetExceeded(LimitName.TOTAL_UNPACKED_BYTES, "x")

    art = make_artifact(FileType.PE_EXE, b"MZ")
    provider = LazyModelProvider(
        art,
        ByteView(b"MZ"),
        {"pe": AnalyzerBinding("pe", frozenset({FileType.PE_EXE}), (), bomb)},
        Limits(),
        Budget(Limits()),
    )
    r = _status(_run(_engine(reg), real_type=FileType.PE_EXE, models=provider))
    assert r.skip_reason is SkipReason.LIMIT_REACHED
    assert provider.limit_events[0].limit is LimitName.TOTAL_UNPACKED_BYTES


def test_row7_per_check_timeout_marks_worker_dirty_and_stops_later_checks():
    reg = CheckRegistry()

    @check(registry=reg, id="TST-110", title="t", applies_to=("*",), timeout_s=0.1, **COMMON)
    def slow(ctx):
        time.sleep(0.6)
        return CheckOutcome.passed()

    @check(registry=reg, id="TST-111", title="t", applies_to=("*",), **COMMON)
    def later(ctx):
        return CheckOutcome.passed()

    run = _run(_engine(reg))
    first, second = run.results
    assert (first.skip_reason, first.detail) == (SkipReason.TIMEOUT, "timeout 0.1s")
    assert run.dirty
    assert (second.skip_reason, second.detail) == (SkipReason.TIMEOUT, "worker dirty")
    assert run.limit_events[0].limit is LimitName.CHECK_TIMEOUT


def test_row8_skipcheck():
    def body(ctx):
        raise SkipCheck(SkipReason.ENCRYPTED, "vba encrypted")

    r = _status(_run(_engine(_single(body))))
    assert (r.skip_reason, r.detail) == (SkipReason.ENCRYPTED, "vba encrypted")


@pytest.mark.parametrize(
    ("limit", "reason"),
    [
        (LimitName.ROOT_TIMEOUT, SkipReason.TIMEOUT),
        (LimitName.TOTAL_UNPACKED_BYTES, SkipReason.LIMIT_REACHED),
    ],
)
def test_row9_budget_exceeded(limit, reason):
    def body(ctx):
        raise BudgetExceeded(limit, "x")

    run = _run(_engine(_single(body)))
    assert _status(run).skip_reason is reason
    assert run.limit_events[0].limit is limit


def test_row10_exception_is_error_and_other_checks_continue():
    reg = CheckRegistry()

    @check(registry=reg, id="TST-120", title="t", applies_to=("*",), **COMMON)
    def boom(ctx):
        raise RuntimeError("bad\nline")

    @check(registry=reg, id="TST-121", title="t", applies_to=("*",), **COMMON)
    def ok(ctx):
        return CheckOutcome.passed()

    run = _run(_engine(reg))
    assert run.results[0].status is CheckStatus.ERROR
    assert run.results[0].detail == "RuntimeError: bad\\x0aline"
    assert run.results[1].status is CheckStatus.PASSED


def test_row11_hit_drafts_and_metrics():
    def body(ctx):
        return CheckOutcome.hit(
            FindingDraft(evidence=(Evidence(EvidenceForm.STRING, "v"),)), patterns_evaluated=7
        )

    run = _run(_engine(_single(body)))
    r = _status(run)
    assert r.status is CheckStatus.HIT and r.metrics == {"patterns_evaluated": 7}
    assert run.drafts[0].check_id == "TST-100" and run.drafts[0].artifact_id == "A-0001"


def test_row11_invalid_outcomes_become_error():
    def no_reason(ctx):
        return CheckOutcome.hit(
            FindingDraft(evidence=(Evidence(EvidenceForm.STRING, "v"),), severity=Severity.HIGH)
        )

    r = _status(_run(_engine(_single(no_reason))))
    assert r.status is CheckStatus.ERROR and "severity_reason" in (r.detail or "")
    r = _status(_run(_engine(_single(lambda ctx: "nope"))))
    assert r.status is CheckStatus.ERROR and r.detail == "invalid_outcome: returned str"


def test_dynamic_not_applicable_and_required_models():
    reg = _single(lambda ctx: CheckOutcome.not_applicable("resource-only DLL"), models=(TEXT,))
    engine = _engine(reg)
    assert _status(_run(engine)).status is CheckStatus.NOT_APPLICABLE
    art = make_artifact(FileType.TEXT, b"x")
    assert [k.name for k in engine.required_models(art)] == ["text"]
    assert engine.required_models(make_artifact(FileType.TEXT, b"x")) == (TEXT,)


def test_every_check_gets_exactly_one_result_in_id_order():
    reg = CheckRegistry()
    for i in (3, 1, 2):

        @check(registry=reg, id=f"TST-13{i}", title="t", applies_to=("*",), **COMMON)
        def c(ctx):
            return CheckOutcome.passed()

    run = _run(_engine(reg))
    assert [r.check_id for r in run.results] == ["TST-131", "TST-132", "TST-133"]
