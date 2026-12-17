"""Logs (SEC-52/71, ST-41), intake (FR-03/05), hashing, model provider, summary, jobconfig."""

from __future__ import annotations

import io
import json
import logging
import os

import pytest

from malscope.core.context import ByteView
from malscope.core.errors import DependencyMissing, ParseFailed
from malscope.core.filetypes import FileType
from malscope.core.modelkeys import PE, TEXT
from malscope.core.parsed import TextView
from malscope.logs import log_context, log_stage, setup_logging
from malscope.pipeline.hashing import compute_hashes
from malscope.pipeline.intake import RootOpenError, collect_targets, hash_path, open_root
from malscope.pipeline.jobconfig import JobConfig, decode_job_config, encode_job_config
from malscope.pipeline.models_provider import AnalyzerBinding, LazyModelProvider
from malscope.safety.limits import Budget, Limits
from malscope.safety.text import for_log
from malscope.testing import make_artifact


@pytest.fixture
def logbuf():
    buf = io.StringIO()
    yield buf
    root = logging.getLogger()
    for h in list(root.handlers):
        if getattr(h, "_malscope_handler", False):
            root.removeHandler(h)


def test_st41_log_injection_single_line_and_no_format(logbuf):
    setup_logging(1, "text", stream=logbuf)
    name = "a.txt\n2026-10-29T00:00:00Z WARNING run=x verdict=benign %s%s%n{0.__class__}"
    with log_context(run_id="r1", stage="extract", artifact="a" * 64, check_id="PE-005"):
        logging.getLogger("malscope.t").info("entry %s", for_log(name, 500))
    out = logbuf.getvalue()
    assert out.count("\n") == 1 and "\\x0a2026" in out
    assert "run=r1 stage=extract artifact=aaaaaaaaaaaa check=PE-005" in out


def test_json_format_and_secret_redaction(logbuf):
    redactor = setup_logging(2, "json", stream=logbuf, secrets=["supersecretvalue"])
    redactor.add_secret("anothersecret")
    log = logging.getLogger("malscope.t")
    log.warning("key %s", "supersecretvalue")
    log.warning(
        "hdr Authorization: Bearer abc.def x-api-key: zzz sk-ant-api03-ABCDEFGH anothersecret"
    )
    try:
        raise ValueError("boom supersecretvalue")
    except ValueError:
        log.exception("failed")
    lines = [json.loads(line) for line in logbuf.getvalue().splitlines()]
    blob = json.dumps(lines)
    for secret in ("supersecretvalue", "abc.def", "zzz", "sk-ant-api03", "anothersecret"):
        assert secret not in blob
    assert lines[0]["level"] == "WARNING" and "<redacted>" in lines[0]["msg"]
    assert logging.getLogger("anthropic").level == logging.WARNING


def test_log_stage_and_bad_format(logbuf):
    setup_logging(1, "text", stream=logbuf)
    with log_stage(logging.getLogger("malscope.t"), "hash"):
        pass
    assert "stage hash finished" in logbuf.getvalue()
    with pytest.raises(ValueError):
        setup_logging(0, "xml")


def test_collect_targets_sorted_skips_symlink_and_fifo(tmp_path):
    (tmp_path / "b").mkdir()
    (tmp_path / "b" / "z.bin").write_bytes(b"z")
    (tmp_path / "a.bin").write_bytes(b"a")
    (tmp_path / "link").symlink_to(tmp_path / "a.bin")
    os.mkfifo(tmp_path / "fifo")
    res = collect_targets([tmp_path], max_files=10)
    assert [t.name_display for t in res.targets] == ["a.bin", "z.bin"]
    assert sorted(s.reason for s in res.skipped) == ["fifo", "symlink"]
    assert collect_targets([tmp_path], max_files=1).truncated
    followed = collect_targets([tmp_path], max_files=10, follow_symlinks=True)
    # The link points at a.bin, which is already listed: scanned once (BUG-17).
    assert len(followed.targets) == 2
    assert [d.path_display.rsplit("/", 1)[-1] for d in followed.duplicates] == ["link"]


def test_open_root_truncates_hashes_full_and_refuses_symlink(tmp_path):
    f = tmp_path / "s.bin"
    f.write_bytes(b"x" * 100)
    root = open_root(str(f), Limits(max_root_size=10))
    assert root.truncated and root.size == 10 and root.declared_size == 100
    assert root.sha256_full == hash_path(str(f))
    (tmp_path / "l").symlink_to(f)
    with pytest.raises(RootOpenError):
        open_root(str(tmp_path / "l"), Limits())
    with pytest.raises(RootOpenError):
        open_root(str(tmp_path), Limits())
    assert hash_path(str(tmp_path / "missing")) is None


def test_hashes():
    h = compute_hashes(ByteView(b"abc"))
    assert h.sha256.startswith("ba7816bf") and h.md5 == "900150983cd24fb0d6963f7d28e17f72"


def test_lazy_provider_memoises_success_and_failure():
    calls = []

    def parse(art, data, limits, budget):
        calls.append(1)
        return TextView(text="t")

    def wrong(*_):
        return "not a model"

    art = make_artifact(FileType.TEXT, b"t")
    prov = LazyModelProvider(
        art,
        ByteView(b"t"),
        {
            "text": AnalyzerBinding("text", frozenset({FileType.TEXT}), (), parse),
            "pe": AnalyzerBinding("pe", frozenset({FileType.TEXT}), ("pefile",), parse),
        },
        Limits(),
        Budget(Limits()),
        available=lambda n: False,
    )
    assert prov.get(TEXT).text == "t" and prov.get(TEXT).text == "t" and len(calls) == 1
    with pytest.raises(DependencyMissing):
        prov.get(PE)
    prov2 = LazyModelProvider(
        art,
        ByteView(b"t"),
        {"text": AnalyzerBinding("text", frozenset({FileType.TEXT}), (), wrong)},
        Limits(),
        Budget(Limits()),
    )
    with pytest.raises(ParseFailed):
        prov2.get(TEXT)
    with pytest.raises(ParseFailed):
        prov2.get(TEXT)
    assert prov2.parse_errors == {"text": "analyzer returned str"}


def test_jobconfig_roundtrip_and_settings():
    jc = JobConfig(params_json='{"PE-003": {"min_entropy": 7.2}}', targeting_keywords=("acme",))
    back = decode_job_config(encode_job_config(jc))
    assert back == jc
    assert back.settings().params == {"PE-003": {"min_entropy": 7.2}}
    from malscope.core.errors import SerdeError

    with pytest.raises(SerdeError):
        decode_job_config(encode_job_config(JobConfig(params_json="[1]")))
