"""Fail-closed semantics (SEC-17, ST-69, RV-17; SECBUG-02/06/07).

An attacker must not be able to *lower* the outcome by making the analysis
fail. Padding that triggers the per-artifact watchdog is the cheapest way.
"""

from __future__ import annotations

from tests.fixtures.builders import pdf, rtf
from tests.security._helpers import counted, fast_config, scan_json

from malscope.core.enums import CheckStatus
from malscope.core.models import CheckResult
from malscope.pipeline.aggregate import _incomplete


def _malicious_rtf() -> bytes:
    return rtf.make_rtf(
        objects=[rtf.RtfObjectSpec("Equation.3", rtf.make_ole1("Equation.3", b"\x1c\x00" * 16))],
        template="http://tpl.invalid/x.dotm",
    )


def _pad_rtf(data: bytes, tokens: int) -> bytes:
    end = data.rfind(b"}")
    return data[:end] + b"{\\*\\template " + b"\\'41" * tokens + b"}" + data[end:]


def test_control_malicious_rtf_scores_high(tmp_path):
    p = tmp_path / "ctrl.rtf"
    p.write_bytes(_malicious_rtf())
    report, _ = scan_json(tmp_path, p)
    assert report["scoring"]["final_score"] >= 70
    assert {"RTF-001", "RTF-002"} <= counted(report)


def test_secbug02_watchdog_padding_must_not_erase_findings(tmp_path):
    p = tmp_path / "padded.rtf"
    p.write_bytes(_pad_rtf(_malicious_rtf(), 60_000))  # ~80 s tokenizer today
    cfg = fast_config(tmp_path, artifact_timeout_s=5, root_timeout_s=60)
    report, _ = scan_json(tmp_path, p, "-c", str(cfg))
    # Before the fix: watchdog -> malicious(70) became inconclusive(0), no finding.
    # The tokenizer is linear now (SECBUG-03a): the padding no longer reaches the
    # watchdog and the original evidence survives.
    assert report["findings"], "an anti-analysis finding (>= medium) is required (SEC-17)"
    assert report["scoring"]["final_score"] >= 40
    assert {"RTF-001", "RTF-002"} <= counted(report)


def test_secbug02_pdf_padding_must_not_erase_findings(tmp_path):
    base = pdf.make_pdf(open_action_js="app.alert('malscope-test')", launch=("cmd.exe", "/c x"))
    i = base.rfind(b"%%EOF")
    p = tmp_path / "padded.pdf"
    p.write_bytes(base[:i] + b"9 0 obj<<>>stream\n" * 100_000 + b"x" * 1_000_000 + base[i:])
    cfg = fast_config(tmp_path, artifact_timeout_s=5, root_timeout_s=60)
    report, _ = scan_json(tmp_path, p, "-c", str(cfg))
    assert report["analysis_incomplete"] is True
    assert report["findings"]
    assert report["scoring"]["final_score"] >= 40


def test_secbug06_check_error_marks_analysis_incomplete():
    results = [CheckResult("STR-001", "A-0001", CheckStatus.ERROR, detail="TypeError: x")]
    assert _incomplete(results, [], []), "a crashing check is a coverage gap (T-23)"


def test_secbug07_str001_runs_without_error(tmp_path):
    """Regression (SECBUG-07, fixed in the working tree during the review).

    ``@check`` had been attached to a helper, so STR-001 raised ``TypeError`` on
    every artifact and - because of SECBUG-06 - silently dropped all network
    IOC detection without marking the analysis incomplete.
    """
    p = tmp_path / "t.txt"
    p.write_bytes(b"see http://evil.invalid/a and 203.0.113.7 now\n")
    report, _ = scan_json(tmp_path, p)
    assert not [r for r in report["check_results"] if r["status"] == "error"]
    assert "STR-001" in counted(report)
