"""Independent QA regression tests (docs/review/QA_REPORT.md).

Every test drives the real CLI (``malscope.cli.main``) in-process on
harmless, generated samples. Tests pinning an open bug are marked
``xfail(strict=True, reason="BUG-xx")`` so they turn red as soon as the bug is
fixed and the marker must be removed.
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import zipfile
from dataclasses import dataclass
from pathlib import Path

from tests.fixtures.builders import ole, ooxml, pe, text
from tests.fixtures.builders import zip as zb

from malscope.cli import main

_ENV_PREFIXES = ("MALSCOPE_", "ANTHROPIC_")


@dataclass
class Result:
    """Exit code and captured streams of one in-process CLI run."""

    returncode: int
    stdout: str
    stderr: str


def run(*args: str, cwd: Path) -> Result:
    """Run ``malscope.cli.main`` in-process (no subprocess, SEC-34)."""
    out, err = io.StringIO(), io.StringIO()
    saved = {k: os.environ.pop(k) for k in list(os.environ) if k.startswith(_ENV_PREFIXES)}
    old_cwd = Path.cwd()
    os.environ["NO_COLOR"] = "1"
    try:
        os.chdir(cwd)
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(list(args))
    finally:
        os.chdir(old_cwd)
        os.environ.update(saved)
    return Result(code, out.getvalue(), err.getvalue())


def scan_json(tmp_path: Path, path: Path, *extra: str) -> tuple[dict, Result]:
    out = tmp_path / f"{path.name}.report.json"
    proc = run("scan", str(path), "--no-ai", "--no-color", "--json", str(out), *extra, cwd=tmp_path)
    assert out.exists(), proc.stderr
    return json.loads(out.read_text()), proc


def write(tmp_path: Path, name: str, data: bytes) -> Path:
    p = tmp_path / name
    p.write_bytes(data)
    return p


def active(report: dict) -> list[tuple[str, str]]:
    names = {a["id"]: a["name_display"] for a in report["artifacts"]}
    return [
        (f["check_id"], names[f["artifact_id"]])
        for f in report["findings"]
        if not f["suppressed_by"]
    ]


def assert_counts(report: dict) -> None:
    c = report["check_stats"]
    total = c["passed"] + c["hit"] + c["not_applicable"] + c["skipped_total"] + c["error"]
    assert total == c["registered_checks"] * c["artifacts"]
    assert report["finding_stats"]["total"] == len(active(report))


# --------------------------------------------------------------------------- #
# Verified fixes (must stay green)
# --------------------------------------------------------------------------- #


def test_docm_vba_findings_once(tmp_path):
    """Lead fix (1): OFF-001/OFF-002 are not reported on docm + vbaProject.bin + module."""
    p = write(
        tmp_path,
        "a.docm",
        ooxml.make_ooxml("docm", vba_modules={"Module1": "Sub AutoOpen()\nEnd Sub\n"}),
    )
    report, proc = scan_json(tmp_path, p)
    assert proc.returncode == 0
    assert_counts(report)
    ids = [cid for cid, _ in active(report)]
    assert ids.count("OFF-001") == 1 and ids.count("OFF-002") == 1, active(report)


def test_console_count_equals_json(tmp_path):
    """FR-19 / AC-07: console headline N == passed + hit."""
    p = write(tmp_path, "a.doc", ole.make_ole_doc(vba_modules={"M": "Sub AutoOpen()\nEnd Sub\n"}))
    report, proc = scan_json(tmp_path, p)
    c = report["check_stats"]
    assert f"{c['passed'] + c['hit']} checks run" in proc.stdout
    assert f"{c['passed'] + c['hit']} evaluated" in proc.stdout


def test_extension_mismatch_pdf_and_jpg(tmp_path):
    """AC-02 (.pdf/.jpg part): MZ content -> pe and GEN-001 high."""
    for name in ("invoice.pdf", "photo.jpg"):
        report, _ = scan_json(tmp_path, write(tmp_path, name, pe.make_min_pe()))
        assert report["artifacts"][0]["type_info"]["real_type"] == "pe_exe"
        sev = {f["check_id"]: f["severity"] for f in report["findings"]}
        assert sev.get("GEN-001") == "high", sev


# --------------------------------------------------------------------------- #
# Open bugs
# --------------------------------------------------------------------------- #


# BUG-01: fixed (QA fix round); keep as regression.
def test_nonexistent_path_is_an_error(tmp_path):
    proc = run("scan", str(tmp_path / "does-not-exist"), "--no-ai", cwd=tmp_path)
    assert proc.returncode in (2, 3)
    assert "does-not-exist" in proc.stderr + proc.stdout


# BUG-02: fixed (QA fix round); keep as regression.
def test_follow_symlinks_scans_linked_file(tmp_path):
    target = write(tmp_path, "real.exe", pe.make_min_pe())
    d = tmp_path / "d"
    d.mkdir()
    (d / "link.exe").symlink_to(target)
    proc = run(
        "scan",
        str(d),
        "--follow-symlinks",
        "--no-ai",
        "-q",
        "-o",
        str(tmp_path / "o"),
        "--json",
        str(tmp_path / "o"),
        cwd=tmp_path,
    )
    assert proc.returncode == 0, proc.stderr


# BUG-03: fixed (QA fix round); keep as regression.
def test_skipped_symlink_is_listed(tmp_path):
    """FR-05: skipped symlinks are listed with their reason."""
    target = write(tmp_path, "real.exe", pe.make_min_pe())
    d = tmp_path / "d"
    d.mkdir()
    (d / "a.exe").write_bytes(pe.make_min_pe())
    (d / "link.exe").symlink_to(target)
    proc = run(
        "scan",
        str(d),
        "--no-ai",
        "-o",
        str(tmp_path / "o"),
        "--json",
        str(tmp_path / "o"),
        cwd=tmp_path,
    )
    assert "link.exe" in proc.stdout + proc.stderr


# BUG-04: fixed in the working tree during the review (verified); keep as regression.
def test_no_ext_mismatch_on_synthetic_child_names(tmp_path):
    """script0.js (html_script) / objN.js (pdf_js) are pipeline names, not attacker claims."""
    report, _ = scan_json(tmp_path, write(tmp_path, "c.html", text.make_clickfix_html()))
    assert ("GEN-001", "script0.js") not in active(report), active(report)


# BUG-05: fixed in the working tree during the review (verified); keep as regression.
def test_hta_is_not_a_polyglot_of_itself(tmp_path):
    report, _ = scan_json(tmp_path, write(tmp_path, "x.hta", text.make_hta()))
    assert report["artifacts"][0]["type_info"]["real_type"] == "hta"
    assert "GEN-007" not in [c for c, _ in active(report)], active(report)


# BUG-06: fixed (QA fix round); keep as regression.
def test_letter_padding_does_not_time_out_str_checks(tmp_path):
    """5 MB of a single letter must not push STR-004 into skipped:timeout."""
    report, _ = scan_json(tmp_path, write(tmp_path, "pad.txt", b"a" * 5_000_000))
    timeouts = [r["check_id"] for r in report["check_results"] if r["skip_reason"] == "timeout"]
    assert timeouts == [], timeouts


# BUG-07: fixed (QA fix round); keep as regression.
def test_corrupt_ole_produces_gen012(tmp_path):
    """FR-22: parse_failed must come with a 'corrupt file' finding."""
    data = ole.make_ole_doc(vba_modules={"M": "Sub AutoOpen()\nEnd Sub\n"})[:300]
    report, _ = scan_json(tmp_path, write(tmp_path, "t.doc", data))
    assert any(r["skip_reason"] == "parse_failed" for r in report["check_results"])
    assert "GEN-012" in [c for c, _ in active(report)]


# BUG-08: fixed (QA fix round); keep as regression.
def test_fail_on_high_with_high_finding(tmp_path):
    """AC-25: a fixture with a high finding exits 10 under --fail-on high."""
    p = write(tmp_path, "t.zip", zb.make_zip([zb.ZipEntrySpec("../../x.txt", b"x")]))
    report, proc = scan_json(tmp_path, p, "--fail-on", "high")
    assert any(f["severity"] == "high" for f in report["findings"])
    assert proc.returncode == 10


# BUG-09: product decision (QA fix round, lead): an extension-less name claims no
# type, so GEN-001 (catalog 8.1: extension-less files are "passed") does not fire.
# The planned info/low "executable content, no extension" note has no catalog
# check yet and is deferred; this test pins the decided behaviour.
def test_no_ext_on_extensionless_pe(tmp_path):
    """AC-02 (extension-less part): real type is still pe_exe, GEN-001 stays passed."""
    report, _ = scan_json(tmp_path, write(tmp_path, "noext", pe.make_min_pe()))
    assert report["artifacts"][0]["type_info"]["real_type"] == "pe_exe"
    assert not any(f["check_id"] == "GEN-001" for f in report["findings"])
    gen001 = [r for r in report["check_results"] if r["check_id"] == "GEN-001"]
    assert gen001 and gen001[0]["status"] == "passed"


# BUG-10: fixed (QA fix round); keep as regression.
def test_java_class_is_not_a_jar(tmp_path):
    report, _ = scan_json(
        tmp_path, write(tmp_path, "A.class", b"\xca\xfe\xba\xbe\x00\x00\x00\x34" + b"\x00" * 40)
    )
    assert report["artifacts"][0]["type_info"]["real_type"] != "jar"
    assert not report["analysis_incomplete"]


def _zip(entries: list[tuple[str, bytes | str]]) -> bytes:
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w") as z:
        for n, d in entries:
            z.writestr(n, d)
    return b.getvalue()


# BUG-11: fixed (QA fix round); keep as regression.
def test_zip_subtypes_odf_vsix_nuget(tmp_path):
    """AC-03: CL 3.3.2 ZIP sub-types."""
    cases = {
        "a.odt": _zip(
            [("mimetype", "application/vnd.oasis.opendocument.text"), ("content.xml", "<x/>")]
        ),
        "a.vsix": _zip([("extension.vsixmanifest", "<x/>"), ("[Content_Types].xml", "<Types/>")]),
        "a.nupkg": _zip([("a.nuspec", "<package/>"), ("[Content_Types].xml", "<Types/>")]),
    }
    for name, data in cases.items():
        report, _ = scan_json(tmp_path, write(tmp_path, name, data))
        ti = report["artifacts"][0]["type_info"]
        assert ti["subtype"] not in (None, "ooxml"), (name, ti)


# BUG-12: fixed in the working tree during the review (verified); keep as regression.
def test_encoded_powershell_cmdline_gets_script_checks(tmp_path):
    report, _ = scan_json(
        tmp_path, write(tmp_path, "run.txt", (text.ps_encoded_command() + "\n").encode())
    )
    assert "SCR-002" in [c for c, _ in active(report)], active(report)


# BUG-13: fixed (QA fix round); keep as regression.
def test_file_names_are_not_defanged_as_domains(tmp_path):
    p = write(
        tmp_path,
        "a.docm",
        ooxml.make_ooxml("docm", vba_modules={"Module1": "Sub AutoOpen()\nEnd Sub\n"}),
    )
    _, proc = scan_json(tmp_path, p)
    assert "Module1[.]vba" not in proc.stdout


# BUG-14: fixed (QA fix round); keep as regression.
def test_max_files_truncation_is_reported(tmp_path):
    d = tmp_path / "d"
    d.mkdir()
    for i in range(3):
        (d / f"{i}.exe").write_bytes(pe.make_min_pe() + bytes([i]))
    proc = run(
        "scan",
        str(d),
        "--max-files",
        "1",
        "--no-ai",
        "-o",
        str(tmp_path / "o"),
        "--json",
        str(tmp_path / "o"),
        cwd=tmp_path,
    )
    out = (proc.stdout + proc.stderr).replace(str(tmp_path), "<tmp>").lower()
    assert "max-files" in out or "max_files" in out or "truncat" in out or "kesil" in out, out[
        -400:
    ]


# BUG-15: fixed (QA fix round); keep as regression.
def test_config_show_command_exists(tmp_path):
    """FR-42 / AC-27: ``malscope config show``."""
    assert run("config", "show", cwd=tmp_path).returncode == 0


# BUG-16: fixed in the working tree during the review (verified); keep as regression.
def test_rtf_objdata_hex_is_not_gen017(tmp_path):
    from tests.fixtures.builders import rtf

    data = rtf.make_rtf(objects=[rtf.RtfObjectSpec("Equation.3", ole.make_equation_object())])
    report, _ = scan_json(tmp_path, write(tmp_path, "e.rtf", data))
    assert ("GEN-017", "e.rtf") not in active(report), active(report)


# BUG-17: fixed (QA fix round); keep as regression.
def test_same_file_twice_is_scanned_once(tmp_path):
    p = write(tmp_path, "a.exe", pe.make_min_pe())
    o = tmp_path / "o"
    run("scan", str(p), str(p), "--no-ai", "-q", "-o", str(o), "--json", str(o), cwd=tmp_path)
    assert len(json.loads((o / "summary.json").read_text())["files"]) == 1


# BUG-18 fixed by ANALYST_REVIEW ANL-11 (offset-free HTM-001 evidence + member echo).
def test_smuggling_reported_once_parent_or_script_child(tmp_path):
    """One observation, one finding: HTM-001 must not be on both the page and script0.js."""
    data = text.make_html_smuggling(zb.make_zip([("a.txt", b"malscope-test")]))
    report, _ = scan_json(tmp_path, write(tmp_path, "s.html", data))
    ids = [c for c, _ in active(report)]
    assert ids.count("HTM-001") == 1, active(report)
