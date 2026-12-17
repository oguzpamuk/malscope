"""Supervisor hardening (SECBUG-02/13/14): exhaustion tracking, escalation, tolerant start-up."""

from __future__ import annotations

from malscope_testplugins import fake_workers, make_container

from malscope.core.enums import CheckStatus, SkipReason
from malscope.core.serde import dumps
from malscope.pipeline.jobconfig import JobConfig, encode_job_config
from malscope.safety.limits import Limits
from malscope.worker.protocol import PROTOCOL_VERSION, WorkerJob
from malscope.worker.supervisor import Supervisor, SupervisorSettings

PLUGINS = {
    "check_packages": ("malscope_testplugins.checks",),
    "analyzer_packages": ("malscope_testplugins.analyzers",),
    "extractor_packages": ("malscope_testplugins.extractors",),
    "type_detector": "malscope_testplugins.typedetect:detect",
}


def _run(tmp_path, data, *, target=None, **limit_kw):
    path = tmp_path / "sample.bin"
    path.write_bytes(data)
    limits = Limits(**{"artifact_timeout_s": 2, "root_timeout_s": 40, **limit_kw})
    job = WorkerJob(
        protocol=PROTOCOL_VERSION,
        run_id="r",
        root_path=str(path),
        root_display_name="sample.bin",
        root_name_raw_b64="",
        temp_dir=str(tmp_path),
        config_json=encode_job_config(JobConfig(limits=limits, **PLUGINS)),
    )
    kw = {"target": target} if target else {}
    return Supervisor(SupervisorSettings(limits=limits, kill_grace_s=0.5), **kw).run_root(job)


def test_watchdog_kill_is_recorded_and_degraded_rerun_keeps_model_free_checks(tmp_path):
    state = _run(tmp_path, make_container([("hang.txt", b"HANG-ANALYZE"), ("ok.txt", b"EVIL")]))
    assert state.exhausted == {"A-0002": "artifact_watchdog:analyze"}
    res = {(r.check_id, r.artifact_id): r for d in state.done.values() for r in d.check_results}
    assert res[("TST-001", "A-0002")].skip_reason is SkipReason.TIMEOUT  # needs the hung model
    assert res[("TST-004", "A-0002")].status is CheckStatus.PASSED  # model-free: still runs
    assert res[("TST-001", "A-0003")].status is CheckStatus.HIT  # sibling evidence kept


def test_poison_escalates_and_never_reenters_a_killed_phase(tmp_path):
    # Attempt 1: the analyzer hangs -> "analyze". Attempt 2 (degraded, model-free
    # checks): a check hangs past the watchdog -> second kill -> "all". Attempt 3
    # skips the artifact entirely and finishes.
    state = _run(tmp_path, b"HANG-ANALYZE SLEEPCHECK", check_timeout_s=30)
    assert state.finished and state.attempts == 3
    assert list(state.poisoned.values()) == ["all"]
    assert state.exhausted == {"A-0001": "artifact_watchdog:analyze"}
    assert "artifact_watchdog:A-0001:checks" in state.incomplete_reasons


def test_root_deadline_records_current_artifact(tmp_path):
    state = _run(
        tmp_path, make_container([("h.txt", b"HANG-ANALYZE")]), artifact_timeout_s=100,
        root_timeout_s=2,
    )  # fmt: skip
    assert state.exhausted.get("A-0002") == "root_timeout:analyze"


def test_log_before_hello_is_not_a_violation(tmp_path):
    state = _run(tmp_path, b"x", target=fake_workers.log_before_hello)
    assert state.finished and not state.ipc_violation
    assert any(m.startswith("plugin_import_failed") for m in state.warnings)


def test_catalog_change_between_attempts_is_tolerated_and_incomplete(tmp_path):
    state = _run(tmp_path, b"x", target=fake_workers.catalog_changes)
    assert state.finished and not state.ipc_violation
    assert "check_catalog_changed" in state.incomplete_reasons
    assert [m.id for m in state.catalog] == ["TST-001", "TST-002"]  # first catalog wins


def test_job_roundtrip_with_all_poison():
    job = WorkerJob(
        protocol=PROTOCOL_VERSION,
        run_id="r",
        root_path="/x",
        root_display_name="x",
        root_name_raw_b64="",
        temp_dir="/t",
        config_json="{}",
        poisoned={"a" * 64: "all"},
    )
    assert '"all"' in dumps(job)
