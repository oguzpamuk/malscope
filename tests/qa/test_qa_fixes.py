"""Regression tests for the QA fix round (docs/review/QA_REPORT.md, CODE_REVIEW CR-xx).

The CLI is driven in-process (SEC-34: no subprocess); samples are generated
with the harmless fixture builders.
"""

from __future__ import annotations

import importlib.util
import io
import json
import os
import sys
import tomllib
import zipfile
from pathlib import Path

import pytest
from tests.fixtures.builders import ole, ooxml, pe
from tests.fixtures.builders import zip as zb
from tests.qa.test_qa_review import run, scan_json, write

from malscope.cli.app import build_parser
from malscope.cli.commands.scan import ScanRun, exit_code, fail_on_hit
from malscope.core.enums import ExitCode, Severity

ROOT = Path(__file__).resolve().parents[2]
_SCORING = str(ROOT / "tests" / "unit" / "scoring")
if _SCORING not in sys.path:
    sys.path.insert(0, _SCORING)

from factories import finding, report  # noqa: E402


def _summary(out: Path) -> dict:
    return json.loads((out / "summary.json").read_text())


def _scan_dir(tmp_path: Path, *paths: str, extra: tuple[str, ...] = ()) -> tuple[Path, object]:
    out = tmp_path / "o"
    proc = run(
        "scan", *paths, "--no-ai", "-q", "-o", str(out), "--json", str(out), *extra, cwd=tmp_path
    )
    return out, proc


# --------------------------------------------------------------------------- #
# BUG-01 / BUG-02 / BUG-03: missing paths, symlinks, skipped targets
# --------------------------------------------------------------------------- #


def test_only_missing_path_exits_2_and_names_it(tmp_path):
    proc = run("scan", str(tmp_path / "nope.exe"), "--no-ai", cwd=tmp_path)
    assert proc.returncode == ExitCode.USAGE
    assert "nope.exe: not found" in proc.stderr
    assert "no scannable target found" in proc.stderr


def test_missing_path_next_to_valid_target_exits_3_and_is_in_summary(tmp_path):
    good = write(tmp_path, "a.exe", pe.make_min_pe())
    out, proc = _scan_dir(tmp_path, str(good), str(tmp_path / "gone.bin"))
    assert proc.returncode == ExitCode.TARGET_FAILED
    assert "gone.bin: not found" in proc.stderr
    summary = _summary(out)
    assert len(summary["files"]) == 1
    assert [f.rsplit("/", 1)[-1] for f in summary["failed"]] == ["gone.bin: not found"]


def test_symlink_argument_is_rejected_without_follow(tmp_path):
    target = write(tmp_path, "real.exe", pe.make_min_pe())
    link = tmp_path / "link.exe"
    link.symlink_to(target)
    proc = run("scan", str(link), "--no-ai", "-q", cwd=tmp_path)
    assert proc.returncode == ExitCode.USAGE
    assert "link.exe: symlink" in proc.stderr


def test_follow_symlinks_on_file_argument_keeps_link_name(tmp_path):
    target = write(tmp_path, "real.exe", pe.make_min_pe())
    link = tmp_path / "link.pdf"
    link.symlink_to(target)
    report_json, proc = scan_json(tmp_path, link, "--follow-symlinks")
    assert proc.returncode == 0, proc.stderr
    assert report_json["target"]["name_display"] == "link.pdf"
    # The claimed name is the link's, so the extension mismatch is still seen.
    assert "GEN-001" in {f["check_id"] for f in report_json["findings"]}


def test_skipped_directory_entries_are_warnings_not_failures(tmp_path):
    d = tmp_path / "d"
    d.mkdir()
    (d / "a.exe").write_bytes(pe.make_min_pe())
    (d / "link.exe").symlink_to(d / "a.exe")
    os.mkfifo(d / "pipe")
    out, proc = _scan_dir(tmp_path, str(d))
    assert proc.returncode == 0, proc.stderr
    skipped = [s.rsplit("/", 1)[-1] for s in _summary(out)["skipped"]]
    assert "link.exe: symlink" in skipped and "pipe: fifo" in skipped
    assert "link.exe: symlink" in proc.stderr and "skipped:" in proc.stderr


# --------------------------------------------------------------------------- #
# BUG-14 / BUG-17
# --------------------------------------------------------------------------- #


def test_max_files_truncation_in_summary_and_stderr(tmp_path):
    d = tmp_path / "d"
    d.mkdir()
    for i in range(3):
        (d / f"{i}.exe").write_bytes(pe.make_min_pe() + bytes([i]))
    out, proc = _scan_dir(tmp_path, str(d), extra=("--max-files", "2"))
    assert proc.returncode == 0
    summary = _summary(out)
    assert summary["truncated"] is True and len(summary["files"]) == 2
    assert "--max-files limit (2)" in proc.stderr


def test_duplicates_by_path_hardlink_and_content(tmp_path):
    a = write(tmp_path, "a.exe", pe.make_min_pe())
    os.link(a, tmp_path / "hard.exe")
    write(tmp_path, "copy.exe", pe.make_min_pe())
    out, proc = _scan_dir(
        tmp_path, str(a), str(a), str(tmp_path / "hard.exe"), str(tmp_path / "copy.exe")
    )
    assert proc.returncode == 0, proc.stderr
    summary = _summary(out)
    assert len(summary["files"]) == 1
    reasons = " | ".join(summary["duplicates"])
    assert "duplicate path" in reasons and "duplicate content" in reasons
    assert len(summary["duplicates"]) == 3


def test_out_dir_inside_scanned_directory_warns(tmp_path):
    d = tmp_path / "d"
    d.mkdir()
    (d / "a.exe").write_bytes(pe.make_min_pe())
    proc = run("scan", str(d), "--no-ai", "-q", "-o", str(d / "reports"), cwd=tmp_path)
    assert "the report directory is inside a scanned directory" in proc.stderr


# --------------------------------------------------------------------------- #
# BUG-08 / AC-25
# --------------------------------------------------------------------------- #


def test_fail_on_uses_counted_finding_severity():
    medium = report([finding(severity=Severity.MEDIUM)])
    high = report([finding(severity=Severity.HIGH)])
    suppressed_high = report(
        [
            finding("F-0001", severity=Severity.MEDIUM),
            finding("F-0002", severity=Severity.HIGH, suppressed_by="PE-001"),
        ]
    )
    assert not fail_on_hit([medium], "high")
    assert fail_on_hit([high], "high") and fail_on_hit([medium], "medium")
    assert not fail_on_hit([suppressed_high], "high")
    assert exit_code(ScanRun((high,)), fail_on="high", write_failed=False) == 10
    assert exit_code(ScanRun((medium,)), fail_on="high", write_failed=False) == 0
    # 2 > 1 > 3 > 10
    rejected = ("x: not found",)
    assert exit_code(ScanRun((), rejected=rejected), fail_on="low", write_failed=False) == 2
    assert (
        exit_code(ScanRun((high,), rejected=("x: not found",)), fail_on="low", write_failed=False)
        == 3
    )


def test_fail_on_medium_only_fixture_exits_0(tmp_path):
    data = ole.make_ole_doc(vba_modules={"M": "Sub Foo()\nEnd Sub\n"})
    rep, proc = scan_json(tmp_path, write(tmp_path, "m.doc", data), "--fail-on", "high")
    counted = {f["severity"] for f in rep["findings"] if not f["suppressed_by"]}
    assert counted and not counted & {"high", "critical"}, counted
    assert proc.returncode == 0


# --------------------------------------------------------------------------- #
# BUG-07 / CR-07: corrupt containers reach GEN-012
# --------------------------------------------------------------------------- #


def _gen012_evidence(rep: dict) -> list[str]:
    return [
        ev["value"] for f in rep["findings"] if f["check_id"] == "GEN-012" for ev in f["evidence"]
    ]


def test_corrupt_zip_entry_is_reported_by_extractor(tmp_path):
    import hashlib

    payload = b"".join(hashlib.sha256(bytes([i])).digest() for i in range(128))  # incompressible
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("a.txt", payload)
    data = bytearray(buf.getvalue())
    start = 30 + len("a.txt")
    data[start + 100 : start + 140] = b"\x00" * 40  # corrupt the entry data (CRC mismatch)
    rep, _ = scan_json(tmp_path, write(tmp_path, "c.zip", bytes(data)))
    evidence = _gen012_evidence(rep)
    assert any(v.startswith("extractor:zip: zip entry at") for v in evidence), evidence


def test_corrupt_ooxml_package_is_gen012(tmp_path):
    data = ooxml.make_ooxml("docx")
    rep, _ = scan_json(tmp_path, write(tmp_path, "t.docx", data[: len(data) // 2]))
    assert _gen012_evidence(rep), [f["check_id"] for f in rep["findings"]]


# --------------------------------------------------------------------------- #
# BUG-10 / BUG-11: type detection
# --------------------------------------------------------------------------- #


def test_zip_subtype_table():
    from malscope.analyzers.typedetect.zip_subtype import classify_zip_names
    from malscope.core.filetypes import FileType

    def cls(*names: str) -> tuple[FileType, str | None]:
        return classify_zip_names([n.encode() for n in names])

    assert cls("[Content_Types].xml", "extension.vsixmanifest") == (FileType.ZIP, "vsix")
    assert cls("[Content_Types].xml", "pkg.nuspec", "lib/x.dll") == (FileType.ZIP, "nuget")
    assert cls("mimetype", "content.xml") == (FileType.ZIP, "odf")
    assert cls("mimetype", "META-INF/manifest.xml") == (FileType.ZIP, "odf")
    assert cls("[Content_Types].xml", "word/document.xml") == (FileType.OOXML, "docx")
    assert cls("[Content_Types].xml", "AppxManifest.xml") == (FileType.ZIP, "msix")
    assert cls("[Content_Types].xml", "other.xml") == (FileType.OOXML, "ooxml")


def test_java_class_scan_is_complete(tmp_path):
    rep, _ = scan_json(
        tmp_path, write(tmp_path, "A.class", b"\xca\xfe\xba\xbe\x00\x00\x00\x34" + b"\x00" * 40)
    )
    ti = rep["artifacts"][0]["type_info"]
    assert (ti["real_type"], ti["subtype"]) == ("unknown", "java_class")
    assert not any(r["skip_reason"] == "parse_failed" for r in rep["check_results"])


# --------------------------------------------------------------------------- #
# BUG-13: names are not defanged as domains; IOCs still are
# --------------------------------------------------------------------------- #


def test_for_name_keeps_names_defangs_iocs():
    from malscope.safety.render import for_name

    assert for_name("Module1.vba") == "Module1.vba"
    assert for_name("sample.ps1.fixture") == "sample.ps1.fixture"
    out = for_name("get https://evil.example/x from 10.1.2.3 \x1b[31m")
    assert "hxxps://evil[.]example" in out and "10[.]1[.]2[.]3" in out and "\x1b" not in out


def test_md_and_html_reports_show_plain_artifact_names(tmp_path):
    p = write(
        tmp_path,
        "a.docm",
        ooxml.make_ooxml("docm", vba_modules={"Module1": "Sub AutoOpen()\nEnd Sub\n"}),
    )
    md, html = tmp_path / "r.md", tmp_path / "r.html"
    proc = run("scan", str(p), "--no-ai", "-q", "--md", str(md), "--html", str(html), cwd=tmp_path)
    assert proc.returncode == 0
    md_text, html_text = md.read_text(), html.read_text()
    tree = md_text[md_text.index("## Artifact tree") :].split("\n## ", 1)[0]
    assert "Module1.vba" in tree and "Module1[.]vba" not in tree
    assert "<code>a.docm</code>" in html_text
    assert "Module1.vba  [" in html_text


def test_config_key_errors_are_not_defanged(tmp_path):
    cfg = write(tmp_path, "c.toml", b"[ai]\nbogus = 1\n")
    proc = run("scan", str(cfg), "--no-ai", "-c", str(cfg), cwd=tmp_path)
    assert proc.returncode == 2 and "ai.bogus" in proc.stderr and "ai[.]bogus" not in proc.stderr


# --------------------------------------------------------------------------- #
# BUG-15 / AC-27: config show
# --------------------------------------------------------------------------- #


def test_config_show_sources_and_secret_status(tmp_path, monkeypatch):
    cfg = write(tmp_path, "c.toml", b"[limits]\nmax_depth = 3\n")
    secret = "sk-ant-QA-SECRET-XYZ-123"  # noqa: S105 - canary, not a credential; secret-scan: allow
    monkeypatch.setenv("MALSCOPE_AI_API_KEY", secret)
    import contextlib

    from malscope.cli import main

    outputs = []
    for extra in ((), ("--format", "json")):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            assert main(["config", "show", "-c", str(cfg), *extra]) == 0
        assert secret not in out.getvalue() + err.getvalue()
        outputs.append(out.getvalue())
    text, json_text = outputs
    assert "MALSCOPE_AI_API_KEY=set" in text
    assert f"max_depth = 3  # --config {cfg}" in text
    assert "check_timeout_s = 10  # defaults" in text
    doc = json.loads(json_text)
    assert doc["secrets"]["MALSCOPE_AI_API_KEY"] == "set"
    assert doc["value_sources"]["limits.max_depth"] == f"--config {cfg}"
    assert doc["config"]["limits"]["max_depth"] == 3


def test_config_show_invalid_config_exits_2(tmp_path):
    cfg = write(tmp_path, "c.toml", b"[ai]\napi_key = 'x'\n")
    assert run("config", "show", "-c", str(cfg), cwd=tmp_path).returncode == 2


# --------------------------------------------------------------------------- #
# CR-08 / CR-10 / CR-21 / CR-22
# --------------------------------------------------------------------------- #


def _load_tool(name: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / f"{name}.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_config_doc_is_generated_and_in_sync():
    tool = _load_tool("gen_config_doc")
    assert tool.main(["--check"]) == 0, "run: python tools/gen_config_doc.py"
    doc = (ROOT / "docs" / "user" / "cli-reference.md").read_text()
    for key in ("critical_floor", "divergence_threshold", "max_worker_restarts", "temp_root"):
        assert f"`{key}`" in doc
    for section in ("[limits]", "[checks]", "[targeting]", "[ioc]", "[plugins]", "[paths]"):
        assert f"`{section}`" in doc


def test_version_lists_only_pyproject_extras(capsys):
    from malscope.cli import main
    from malscope.core.deps import EXTRAS, OPTIONAL_PACKAGES

    pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text())
    extras = pyproject["project"]["optional-dependencies"]
    for extra, pkgs in EXTRAS.items():
        declared = {p.split(">")[0].split("=")[0].split("[")[0] for p in extras[extra]}
        dists = {OPTIONAL_PACKAGES[p].distribution for p in pkgs}
        assert dists == declared, extra
    assert set(EXTRAS) == set(extras) - {"full", "dev"}
    assert main(["version"]) == 0
    out = capsys.readouterr().out
    assert "py7zr" not in out and "pefile" in out


def test_every_scan_option_has_help():
    parser = build_parser()
    sub = next(a for a in parser._actions if a.dest == "command")
    scan = sub.choices["scan"]  # type: ignore[attr-defined]
    missing = [
        a.option_strings[-1]
        for a in scan._actions
        if a.option_strings and not a.help and a.dest != "help"
    ]
    assert not missing, missing


@pytest.mark.skipif(importlib.util.find_spec("defusedxml") is None, reason="defusedxml")
def test_xml_rejection_labels(monkeypatch):
    import defusedxml.common as dexc
    import defusedxml.ElementTree as dET

    from malscope.safety.xml import XmlRejected, safe_xml_fromstring

    def raiser(exc: BaseException):
        def fake(*_a, **_k):
            raise exc

        return fake

    cases = [
        (UnicodeDecodeError("utf-8", b"\xff", 0, 1, "bad"), "malformed"),
        (dexc.EntitiesForbidden("x", None, None, None, None, None), "entity"),
        (dexc.DTDForbidden("x", None, None), "dtd"),
    ]
    for exc, label in cases:
        monkeypatch.setattr(dET, "fromstring", raiser(exc))
        with pytest.raises(XmlRejected) as info:
            safe_xml_fromstring(b"<a/>", use_defusedxml=True)
        assert info.value.reason == label


def test_zip_bomb_1gib_well_within_budget(tmp_path):
    """AC-17 / BUG-06: STR checks no longer dominate the 1 GiB bomb."""
    rep, _ = scan_json(tmp_path, write(tmp_path, "b.zip", zb.make_zip_bomb(1 << 30)))
    assert "ARC-005" in {f["check_id"] for f in rep["findings"]}
    slow = {
        r["check_id"]: r["duration_ms"]
        for r in rep["check_results"]
        if r["check_id"].startswith("STR-") and (r["duration_ms"] or 0) > 3000
    }
    assert not slow, slow
