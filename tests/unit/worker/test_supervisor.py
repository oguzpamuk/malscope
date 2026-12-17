"""Supervisor with real spawned workers: watchdog, hard kill, resume, IPC violations."""

from __future__ import annotations

import pytest
from malscope_testplugins import make_container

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


def run(tmp_path, data, *, target=None, **limit_kw):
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


def results(state):
    return {(r.check_id, r.artifact_id): r for d in state.done.values() for r in d.check_results}


def test_normal_run_hello_catalog_and_isolation(tmp_path, monkeypatch):
    monkeypatch.setenv("MALSCOPE_AI_API_KEY", "sk-ant-should-not-leak")
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.invalid:3128")
    state = run(tmp_path, make_container([("a.txt", b"hello"), ("b.txt", b"EVIL")]))
    assert state.finished and state.attempts == 1 and not state.incomplete_reasons
    assert [m.id for m in state.catalog] == [f"TST-0{i:02d}" for i in range(1, 11)]
    assert len(state.artifacts) == 3 and len(state.done) == 3
    res = results(state)
    assert all(res[("TST-009", a)].status is CheckStatus.PASSED for a in state.artifacts)  # ST-68
    assert all(res[("TST-010", a)].status is CheckStatus.PASSED for a in state.artifacts)  # ST-50
    assert res[("TST-003", "A-0001")].detail == "yara-python"
    assert state.root_sha256_start == state.root_sha256_end and not state.integrity_error


def test_watchdog_kill_in_analyze_poisons_and_resumes(tmp_path):
    data = make_container([("hang.txt", b"HANG-ANALYZE"), ("ok.txt", b"EVIL")])
    state = run(tmp_path, data)
    assert state.finished and state.attempts == 2
    assert "artifact_watchdog:A-0002:analyze" in state.incomplete_reasons
    res = results(state)
    assert res[("TST-001", "A-0002")].skip_reason is SkipReason.TIMEOUT
    assert res[("TST-001", "A-0002")].detail == "artifact watchdog"
    assert res[("TST-001", "A-0003")].status is CheckStatus.HIT  # sibling still analysed
    assert sorted(state.done) == ["A-0001", "A-0002", "A-0003"]


def test_watchdog_kill_in_extract_drops_partial_children(tmp_path):
    inner = make_container([("x.txt", b"x"), ("!hang", b"")])
    state = run(tmp_path, make_container([("inner.zip", inner), ("ok.txt", b"ok")]))
    assert state.finished
    assert "artifact_watchdog:A-0002:extract" in state.incomplete_reasons
    inner_node = next(n for n in state.nodes.values() if n.artifact_id == "A-0002")
    assert inner_node.not_analyzed_reason is SkipReason.TIMEOUT
    assert all(n.parent_node_id != inner_node.node_id for n in state.nodes.values())
    assert set(state.artifacts) == set(state.done)


def test_worker_crash_is_resumed(tmp_path):
    state = run(tmp_path, make_container([("c.txt", b"CRASH-ANALYZE"), ("ok.txt", b"ok")]))
    assert state.finished and state.attempts == 2
    assert "worker_crash:A-0002:analyze" in state.incomplete_reasons
    assert results(state)[("TST-001", "A-0003")].status is CheckStatus.PASSED


def test_dirty_worker_after_check_timeout_is_resumed(tmp_path):
    state = run(
        tmp_path, make_container([("s.txt", b"SLEEPCHECK"), ("ok.txt", b"EVIL")]), check_timeout_s=1
    )
    assert state.finished and state.attempts == 2 and "worker_dirty" in state.incomplete_reasons
    res = results(state)
    assert res[("TST-005", "A-0002")].skip_reason is SkipReason.TIMEOUT
    assert res[("TST-006", "A-0002")].detail == "worker dirty"
    assert res[("TST-001", "A-0003")].status is CheckStatus.HIT


def test_restarts_exhausted(tmp_path):
    state = run(tmp_path, make_container([("h.txt", b"HANG-ANALYZE")]), max_worker_restarts=0)
    assert not state.finished and "worker_restarts_exhausted" in state.incomplete_reasons


def test_root_timeout_hard_kill(tmp_path):
    state = run(
        tmp_path,
        make_container([("h.txt", b"HANG-ANALYZE")]),
        artifact_timeout_s=100,
        root_timeout_s=2,
    )
    assert not state.finished and "root_timeout" in state.incomplete_reasons
    assert "A-0001" in state.done


def test_root_open_failure_is_fatal(tmp_path):
    limits = Limits()
    job = WorkerJob(
        protocol=PROTOCOL_VERSION,
        run_id="r",
        root_path=str(tmp_path / "missing"),
        root_display_name="m",
        root_name_raw_b64="",
        temp_dir=str(tmp_path),
        config_json=encode_job_config(JobConfig(limits=limits, **PLUGINS)),
    )
    state = Supervisor(SupervisorSettings(limits=limits, kill_grace_s=0.5)).run_root(job)
    assert not state.started and state.fatal and "root_open_failed" in state.fatal
    assert state.attempts == 1


@pytest.mark.parametrize("name", ["garbage", "oversized", "no_hello", "unknown_key"])
def test_ipc_violations_kill_worker_without_resume(tmp_path, name):
    import malscope_testplugins.badworker as bad

    state = run(tmp_path, b"x", target=getattr(bad, name), max_ipc_message_bytes=1_000_000)
    assert state.ipc_violation and state.attempts == 1 and not state.finished
    assert "ipc_violation" in state.incomplete_reasons


def test_job_json_has_no_secrets(monkeypatch):
    monkeypatch.setenv("MALSCOPE_AI_API_KEY", "sk-ant-zzz")
    text = dumps(JobConfig())
    assert "sk-ant" not in text and "api" not in text.lower()
