"""CLI: argument parsing, exit codes, outputs, key hygiene (orchestrator mocked)."""

from __future__ import annotations

import json
import os
import sys
import types
from pathlib import Path

import pytest
from factories import finding, report

from malscope.cli import main
from malscope.cli.commands.scan import ScanRun, exit_code, parse_size
from malscope.core.enums import ExitCode, Severity
from malscope.core.errors import ConfigError

CANARY = "sk-ant-TEST-CANARY-0123456789abcdef"  # secret-scan: allow (test canary)


class FakeOrchestrator:
    """Stand-in for malscope.pipeline.orchestrator; scores with the real scorer."""

    def __init__(self, findings_by_target=None, failed=(), raises=None):
        self.findings_by_target = findings_by_target or {}
        self.failed = tuple(failed)
        self.raises = raises
        self.calls = []

    def scan_many(self, paths, config, *, jobs=1, scorer=None, options=None):
        targets = [Path(p) for p in paths]
        kw = {"jobs": jobs, "follow_symlinks": options.follow_symlinks}
        self.calls.append(
            {
                "targets": targets,
                "config": config,
                "scorer": scorer,
                **kw,
                "environ_has_key": any(
                    k in os.environ for k in ("MALSCOPE_AI_API_KEY", "ANTHROPIC_API_KEY")
                ),
            }
        )
        if self.raises is not None:
            raise self.raises
        from factories import artifact, scoring_input, stats

        reports = []
        for i, t in enumerate(targets):
            fs = self.findings_by_target.get(t.name, [])
            base = report(fs, name=t.name)
            root = artifact(name=t.name)
            sha = f"{i:064x}"
            root = type(root)(
                **{
                    **{f: getattr(root, f) for f in root.__dataclass_fields__},
                    "hashes": type(root.hashes)(sha256=sha, md5="0" * 32, sha1="0" * 40),
                }
            )
            inp = scoring_input(fs, artifacts=(root,), check_stats=stats())
            scoring = scorer.score(inp)
            target = type(base.target)(
                **{
                    **{f: getattr(base.target, f) for f in base.target.__dataclass_fields__},
                    "sha256_before": sha,
                    "sha256_after": sha,
                }
            )
            reports.append(
                type(base)(
                    **{
                        **{f: getattr(base, f) for f in base.__dataclass_fields__},
                        "scoring": scoring,
                        "target": target,
                        "artifacts": (root,),
                    }
                )
            )
        failures = [
            types.SimpleNamespace(
                target=types.SimpleNamespace(name_display=n), reason="cannot open"
            )
            for n in self.failed
        ]
        return types.SimpleNamespace(reports=reports, failures=failures)


@pytest.fixture
def orch(monkeypatch, tmp_path):
    fake = FakeOrchestrator()
    mod = types.ModuleType("malscope.pipeline.orchestrator")
    mod.scan_many = fake.scan_many
    mod.ScanOptions = types.SimpleNamespace
    monkeypatch.setitem(sys.modules, "malscope.pipeline.orchestrator", mod)
    import malscope.pipeline as pipeline_pkg

    monkeypatch.setattr(pipeline_pkg, "orchestrator", mod, raising=False)
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    for var in (
        "MALSCOPE_AI_API_KEY",
        "ANTHROPIC_API_KEY",
        "MALSCOPE_CONFIG",
        "MALSCOPE_OFFLINE",
        "MALSCOPE_NO_AI",
        "MALSCOPE_NO_INTEL",
        "MALSCOPE_VT_API_KEY",
        "MALSCOPE_ABUSECH_API_KEY",
        "MALSCOPE_ABUSEIPDB_API_KEY",
    ):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.chdir(tmp_path)
    return fake


def _sample(tmp_path, name="sample.bin"):
    p = tmp_path / name
    p.write_bytes(b"harmless test content")
    return p


def test_help_and_version(capsys):
    assert main(["--help"]) == 0
    assert main(["version"]) == 0
    out = capsys.readouterr().out
    assert "malscope" in out and "anthropic" in out


def test_usage_errors_exit_2(capsys):
    assert main(["scan", "x", "--ai", "--no-ai"]) == ExitCode.USAGE
    assert main(["scan"]) == ExitCode.USAGE
    assert main([]) == ExitCode.USAGE
    assert main(["bogus"]) == ExitCode.USAGE


def test_scan_no_ai_writes_reports_0600(orch, tmp_path, capsys):
    s = _sample(tmp_path)
    orch.findings_by_target = {"sample.bin": [finding("F-0001", "LNK-001", severity=Severity.HIGH)]}
    out_json, out_md, out_html = tmp_path / "r.json", tmp_path / "r.md", tmp_path / "r.html"
    rc = main(
        [
            "scan",
            str(s),
            "--no-ai",
            "--json",
            str(out_json),
            "--md",
            str(out_md),
            "--html",
            str(out_html),
        ]
    )
    assert rc == ExitCode.OK
    for p in (out_json, out_md, out_html):
        assert p.stat().st_mode & 0o777 == 0o600
    data = json.loads(out_json.read_text())
    assert data["scoring"]["ai"]["reason"] == "--no-ai"
    out = capsys.readouterr().out
    assert "checks run" in out and str(out_json) in out
    assert orch.calls[0]["jobs"] == 1 and orch.calls[0]["follow_symlinks"] is False


def test_default_formats_go_to_out_dir(orch, tmp_path):
    s = _sample(tmp_path)
    assert main(["scan", str(s), "--no-ai", "-q", "-o", str(tmp_path / "out")]) == 0
    files = list((tmp_path / "out").glob("*.json"))
    assert len(files) == 1 and files[0].name == f"{0:064x}.json"


def test_multi_target_dir_and_summary(orch, tmp_path, capsys):
    a, b = _sample(tmp_path, "a.bin"), _sample(tmp_path, "b.bin")
    orch.findings_by_target = {"b.bin": [finding("F-0001", "SCR-005", severity=Severity.CRITICAL)]}
    rc = main(
        [
            "scan",
            str(a),
            str(b),
            "--no-ai",
            "--json",
            str(tmp_path / "rep"),
            "-o",
            str(tmp_path / "rep"),
        ]
    )
    assert rc == 0
    assert len(list((tmp_path / "rep").glob("0*.json"))) == 2
    summary = json.loads((tmp_path / "rep" / "summary.json").read_text())
    assert summary["files"][0]["final_score"] >= 70
    assert "2 files analysed" in capsys.readouterr().out


@pytest.mark.parametrize(
    ("sev", "fail_on", "code"),
    [
        (Severity.HIGH, "high", ExitCode.FAIL_ON_THRESHOLD),
        (Severity.MEDIUM, "high", ExitCode.OK),
        (Severity.CRITICAL, "critical", ExitCode.FAIL_ON_THRESHOLD),
    ],
)
def test_fail_on_ac25(orch, tmp_path, sev, fail_on, code):
    s = _sample(tmp_path)
    many = [finding(f"F-000{i}", f"SCR-00{i}", severity=sev) for i in range(1, 5)]
    orch.findings_by_target = {"sample.bin": many}
    assert (
        main(["scan", str(s), "--no-ai", "-q", "-o", str(tmp_path / "o"), "--fail-on", fail_on])
        == code
    )


def test_invalid_config_exit_2(orch, tmp_path, capsys):
    bad = tmp_path / "bad.toml"
    bad.write_text("[ai]\napi_key = 'sk-ant-TEST-x'\n")
    assert main(["scan", str(_sample(tmp_path)), "-c", str(bad)]) == ExitCode.USAGE
    bad.write_text("[ai]\ntemperature = 0\n")
    assert main(["scan", str(_sample(tmp_path)), "-c", str(bad)]) == ExitCode.USAGE
    assert "sk-ant-TEST-x" not in capsys.readouterr().err


def test_target_failure_exit_3_and_internal_exit_1(orch, tmp_path):
    s = _sample(tmp_path)
    orch.failed = ("missing.bin",)
    assert (
        main(["scan", str(s), "--no-ai", "-q", "-o", str(tmp_path / "o")]) == ExitCode.TARGET_FAILED
    )
    orch.failed = ()
    orch.raises = RuntimeError("boom")
    assert main(["scan", str(s), "--no-ai", "-q"]) == ExitCode.INTERNAL
    orch.raises = ConfigError("keep-extracted inside scanned dir")
    assert main(["scan", str(s), "--no-ai", "-q"]) == ExitCode.USAGE


def test_missing_orchestrator_is_internal_error(monkeypatch, tmp_path):
    monkeypatch.setitem(sys.modules, "malscope.pipeline.orchestrator", None)
    monkeypatch.chdir(tmp_path)
    assert main(["scan", str(_sample(tmp_path)), "--no-ai", "-q"]) == ExitCode.INTERNAL


def test_key_removed_from_environ_and_never_written_ac27(orch, tmp_path, monkeypatch, capsys):
    """ST-60 (mock provider, -vv, all formats): canary key absent from every output."""
    monkeypatch.setenv("MALSCOPE_AI_API_KEY", CANARY)
    s = _sample(tmp_path)
    orch.findings_by_target = {
        "sample.bin": [finding("F-0001", evidence=["Authorization: Bearer sample-token-123"])]
    }
    dbg = tmp_path / "payload.txt"
    rc = main(
        [
            "scan",
            str(s),
            "--ai-provider",
            "mock",
            "-vv",
            "--debug-ai-payload",
            str(dbg),
            "--json",
            str(tmp_path / "r.json"),
            "--md",
            str(tmp_path / "r.md"),
            "--html",
            str(tmp_path / "r.html"),
        ]
    )
    assert rc == 0
    assert "MALSCOPE_AI_API_KEY" not in os.environ and orch.calls[0]["environ_has_key"] is False
    captured = capsys.readouterr()
    blobs = (
        [captured.out, captured.err]
        + [p.read_text() for p in tmp_path.glob("r.*")]
        + [dbg.read_text()]
    )
    import base64
    import urllib.parse

    for blob in blobs:
        for v in (CANARY, base64.b64encode(CANARY.encode()).decode(), urllib.parse.quote(CANARY)):
            assert v not in blob
    data = json.loads((tmp_path / "r.json").read_text())
    assert data["scoring"]["ai"]["status"] == "ok" and data["scoring"]["ai"]["provider"] == "mock"


def test_no_key_warns_and_falls_back(orch, tmp_path, capsys):
    rc = main(["scan", str(_sample(tmp_path)), "-o", str(tmp_path / "o")])
    assert rc == 0
    out = capsys.readouterr().out
    assert "MALSCOPE_AI_API_KEY is not set" in out


def test_offline_flag_passed_to_scorer(orch, tmp_path):
    main(["scan", str(_sample(tmp_path)), "--offline", "-q", "-o", str(tmp_path / "o")])
    scorer = orch.calls[0]["scorer"]
    assert scorer.options.flags.offline


def test_cli_overrides_reach_config(orch, tmp_path):
    main(
        [
            "scan",
            str(_sample(tmp_path)),
            "--no-ai",
            "-q",
            "-o",
            str(tmp_path / "o"),
            "--max-depth",
            "3",
            "--max-file-size",
            "10MB",
            "--disable",
            "GEN-006",
        ]
    )
    cfg = orch.calls[0]["config"]
    assert cfg.limits.max_depth == 3 and cfg.limits.max_root_size == 10 * 1024**2
    assert "GEN-006" in cfg.disable


def test_parse_size_and_exit_code_precedence():
    assert (
        parse_size("512MB") == 512 * 1024**2 and parse_size("10k") == 10240 and parse_size("7") == 7
    )
    with pytest.raises(ConfigError):
        parse_size("lots")
    r = report([finding(severity=Severity.CRITICAL)])
    assert (
        exit_code(ScanRun((r,), ("x",)), fail_on="low", write_failed=False)
        == ExitCode.TARGET_FAILED
    )
    assert (
        exit_code(ScanRun((r,), (), internal_error=True), fail_on="low", write_failed=False)
        == ExitCode.INTERNAL
    )
    assert exit_code(ScanRun((r,)), fail_on="low", write_failed=False) == ExitCode.FAIL_ON_THRESHOLD
    assert exit_code(ScanRun((r,)), fail_on=None, write_failed=True) == ExitCode.TARGET_FAILED


@pytest.fixture
def only_reference_check(monkeypatch):
    """Isolate from WP-3/WP-4 work in progress: register only the reference check PE-005."""
    import importlib

    import malscope.core.registry as registry

    def fake_discover(**kwargs):
        importlib.import_module("malscope.checks.pe.pe_005_rwx_section")
        return registry.DEFAULT_REGISTRY

    monkeypatch.setattr(registry, "discover_checks", fake_discover)


def test_checks_list_and_show(capsys, only_reference_check):
    assert main(["checks", "list"]) == 0
    out = capsys.readouterr().out
    assert "PE-005" in out and "Total" in out and "SEVERITY" in out
    assert main(["checks", "list", "--family", "PE", "--format", "json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data and all(d["id"].startswith("PE-") for d in data)
    assert main(["checks", "show", "PE-005"]) == 0
    shown = capsys.readouterr().out
    assert "PE.SECTION.RWX" in shown and "Dedup group" in shown
    assert main(["checks", "show", "PE.SECTION.RWX", "--format", "json"]) == 0
    assert json.loads(capsys.readouterr().out)["id"] == "PE-005"
    assert main(["checks", "show", "XX-999"]) == ExitCode.USAGE


def test_checks_registry_import_error_is_exit_1(monkeypatch, capsys):
    import malscope.core.registry as registry

    def broken(**kwargs):
        raise ModuleNotFoundError("malscope.checks.xx")

    monkeypatch.setattr(registry, "discover_checks", broken)
    assert main(["checks", "list"]) == ExitCode.INTERNAL
    assert "could not load the check registry" in capsys.readouterr().err


def test_keyboard_interrupt_130(monkeypatch):
    from malscope.cli import app

    def boom(args):
        raise KeyboardInterrupt

    monkeypatch.setattr(app, "dispatch", boom)
    assert main(["version"]) == ExitCode.INTERRUPTED


def test_console_output_has_no_raw_escapes(orch, tmp_path, capsys):
    orch.findings_by_target = {"sample.bin": [finding(evidence=["\x1b]52;c;x\x07 \x1b[2J"])]}
    main(["scan", str(_sample(tmp_path)), "--no-ai", "-o", str(tmp_path / "o")])
    out = capsys.readouterr().out
    assert "\x1b" not in out and "\x07" not in out


def test_module_entrypoint_exists():
    assert Path(sys.modules["malscope.cli"].__file__).exists()


@pytest.fixture
def intel_calls(monkeypatch, tmp_path):
    """Fake TI transport (no network) and an isolated answer cache."""
    import malscope.intel.service as intel_service

    calls: list[str] = []

    def fake(method, url, headers, body, timeout):
        calls.append(url)
        return 404, b"{}"

    monkeypatch.setattr(intel_service, "_default_transport", fake)
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "cache"))
    return calls


def _intel_status(tmp_path):
    doc = json.loads(next((tmp_path / "o").glob("*.json")).read_text(encoding="utf-8"))
    return doc["threat_intel"]


def test_intel_lookup_runs_with_key_and_key_is_removed(orch, tmp_path, monkeypatch, intel_calls):
    monkeypatch.setenv("MALSCOPE_VT_API_KEY", "vt-test-key")
    rc = main(["scan", str(_sample(tmp_path)), "--no-ai", "-q", "-o", str(tmp_path / "o")])
    assert rc == 0
    ti = _intel_status(tmp_path)
    assert ti["status"] == "done" and ti["indicators"][0]["verdict"] == "not_found"
    assert len(intel_calls) == 1 and "virustotal.com/api/v3/files/" in intel_calls[0]
    assert "MALSCOPE_VT_API_KEY" not in os.environ


@pytest.mark.parametrize(("flag", "status"), [("--no-intel", "disabled"), ("--offline", "offline")])
def test_intel_flags_prevent_lookups(orch, tmp_path, monkeypatch, intel_calls, flag, status):
    monkeypatch.setenv("MALSCOPE_VT_API_KEY", "vt-test-key")
    main(["scan", str(_sample(tmp_path)), "--no-ai", flag, "-q", "-o", str(tmp_path / "o")])
    assert _intel_status(tmp_path)["status"] == status and intel_calls == []


def test_intel_without_keys_reports_why(orch, tmp_path, intel_calls):
    main(["scan", str(_sample(tmp_path)), "--no-ai", "-o", str(tmp_path / "o")])
    assert _intel_status(tmp_path)["status"] == "no_api_keys" and intel_calls == []
