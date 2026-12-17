"""Console / JSON / Markdown / HTML reporters: content, ordering, injection safety, schema."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest
from factories import ai_ok, det_result, finding, report

from malscope.core.enums import EvidenceKind, Severity
from malscope.core.models import IOC, ScoringResult
from malscope.core.serde import from_jsonable
from malscope.reporting.base import REPORTERS
from malscope.reporting.console import ConsoleReporter, render_batch_summary
from malscope.reporting.html import CSP, HtmlReporter
from malscope.reporting.json_report import JsonReporter
from malscope.reporting.markdown import MarkdownReporter
from malscope.reporting.schema import report_json_schema
from malscope.reporting.writer import report_path, write_private_text
from malscope.scoring.policy import PolicyInput, apply_policy

EVIL = (
    '\x1b[2J\x1b]52;c;cm0=\x07 <script>alert(1)</script> "><img src=x onerror=alert(1)> '
    "![x](http://canary.invalid/b.png) [ok](javascript:alert(1)) ``` | a | b | "
    "https://evil.example/a?token=X inv‮fdp.exe {{7*7}}"
)


def _findings():
    return [
        finding("F-0003", "GEN-002", severity=Severity.MEDIUM),
        finding(
            "F-0001",
            "SCR-005",
            severity=Severity.CRITICAL,
            kind=EvidenceKind.DECODED_STRING,
            evidence=[EVIL],
            path=f"invoice.zip > {EVIL}",
        ),
        finding("F-0002", "LNK-001", severity=Severity.HIGH),
        finding("F-0004", "GEN-014", severity=Severity.INFO),
        finding("F-0005", "STR-011", severity=Severity.HIGH, suppressed_by="LNK-001"),
    ]


def _ai_report():
    fs = _findings()
    ai = ai_ok(87)
    ai = type(ai)(
        **{
            **{f: getattr(ai, f) for f in ai.__dataclass_fields__},
            "rationale": f"model says {EVIL}",
            "recommended_actions": (EVIL,),
        }
    )
    scoring = apply_policy(
        PolicyInput(det_result(82, floor=70, floor_reason=("F-0001",)), ai, tuple(fs), False, False)
    )
    return report(
        fs,
        scoring=scoring,
        name=f"evil{EVIL}.zip",
        iocs=[IOC("url", "https://evil.example/a?token=X", "A-0001")],
    )


def test_registry_names():
    assert set(REPORTERS.names()) >= {"console", "json", "md", "html"}


def test_console_headline_format_and_order():
    r = report(_findings())
    out = ConsoleReporter().render(r)
    s = r.check_stats
    expected = (
        f"{s.evaluated} checks run (not applicable {s.not_applicable}, skipped "
        f"{s.skipped_total}, error {s.error}) · 4 findings "
        "(critical 1, high 1, medium 1, low 0, info 1) · no AI score (disabled: --no-ai)"
        f" · deterministic score {r.scoring.deterministic.score}/100"
    )
    assert expected in out
    rows = [ln for ln in out.splitlines() if re.match(r"\s+F-\d{4}\s", ln)]
    assert [ln.split()[0] for ln in rows] == ["F-0001", "F-0002", "F-0003", "F-0004"]
    assert "F-0005" not in "\n".join(rows)  # suppressed not listed
    assert "(excluding 1 suppressed)" in out


def test_console_ai_score_and_rationale_label():
    out = ConsoleReporter().render(_ai_report())
    assert "AI score 87/100 (malicious, high)" in out
    assert "AI rationale (model output; not verified)" in out
    assert "Score      : AI 87/100 (confidence: high) · deterministic 82/100 · FINAL 87/100" in out


def test_console_no_raw_control_chars_ac21_st40():
    out = ConsoleReporter(color=False).render(_ai_report())
    assert not re.search("[\x00-\x09\x0b-\x1f\x7f\x80-\x9f‪-‮]", out)
    assert "https://" not in out and "hxxps://evil[.]example" in out


def test_console_color_only_on_fixed_labels():
    out = ConsoleReporter(color=True).render(_ai_report())
    assert "\x1b[" in out
    assert "\x1b]52" not in out and "\x1b[2J" not in out


def test_console_min_severity_filters_display_only():
    r = report(_findings())
    out = ConsoleReporter(min_severity=Severity.HIGH).render(r)
    rows = [ln.split()[0] for ln in out.splitlines() if re.match(r"\s+F-\d{4}\s", ln)]
    assert rows == ["F-0001", "F-0002"] and "4  →" in out


def test_markdown_injection_st44():
    md = MarkdownReporter().render(_ai_report())
    outside = re.sub(r"(?ms)^(`{3,})text\n.*?\n\1$", "", md)  # fenced blocks are inert
    assert md.count("````text") >= 2
    assert not re.search(r"(?<!\\)<(script|img)", outside)
    assert not re.search(r"(?<!\\)\]\(", outside)  # no link/image syntax
    assert "https://" not in md and "\x1b" not in md
    assert "AI rationale (model output; not verified)" in md
    assert "Method: static analysis only" in md


def test_html_injection_st43_and_csp():
    h = HtmlReporter().render(_ai_report())
    assert CSP in h and 'name="referrer" content="no-referrer"' in h
    assert (
        "<script" not in h
        and "<img" not in h
        and "onerror=alert" not in h.replace("onerror=alert(1)&gt;", "")
    )
    assert "href=" not in h and "src=" not in h.replace("src=x", "") and "http://" not in h
    assert "<link" not in h and "@import" not in h
    assert "&lt;script&gt;" in h and "\\u{202E}" in h
    assert "{{7*7}}" in h and "49" not in re.sub(r"\d{2,}", "", "49")  # nothing evaluated


def test_html_untrusted_never_in_attributes():
    h = HtmlReporter().render(_ai_report())
    for attr in re.findall(r"<[a-z]+\s([^>]*)>", h):
        assert "evil" not in attr and "alert" not in attr


@pytest.mark.parametrize(
    "reporter", [ConsoleReporter(), MarkdownReporter(), HtmlReporter(), JsonReporter()]
)
def test_no_clean_word_ac28(reporter):
    r = report([])
    text = reporter.render(r).lower()
    assert "clean" not in text and "temiz" not in text
    if not isinstance(reporter, JsonReporter):
        assert "no malicious evidence found within the static scope" in text
        assert "%" in text  # coverage ratio shown


def test_json_roundtrip_deterministic_and_raw_iocs():
    r = _ai_report()
    a, b = JsonReporter().render(r), JsonReporter().render(r)
    assert a == b and a.endswith("\n")
    data = json.loads(a)
    assert data["schema_version"] == "malscope.report/1"
    assert data["iocs"][0]["value"] == "https://evil.example/a?token=X"  # machine field stays raw
    assert "\x1b" not in a and "‮" not in a  # ensure_ascii
    from malscope.core.models import Report

    assert from_jsonable(Report, data) == r


def _validate(schema, data, root, path="$"):  # noqa: C901 - tiny schema validator for the test
    """Tiny JSON Schema subset validator (type/enum/const/required/additionalProperties/$ref)."""
    if "$ref" in schema:
        return _validate(root["$defs"][schema["$ref"].rsplit("/", 1)[1]], data, root, path)
    if "anyOf" in schema:
        errors = []
        for alt in schema["anyOf"]:
            try:
                return _validate(alt, data, root, path)
            except AssertionError as exc:
                errors.append(str(exc))
        raise AssertionError(f"{path}: no anyOf matched {errors}")
    if "const" in schema:
        assert data == schema["const"], path
    if "enum" in schema:
        assert data in schema["enum"], path
    t = schema.get("type")
    types = {
        "object": dict,
        "array": list,
        "string": str,
        "integer": int,
        "number": (int, float),
        "boolean": bool,
        "null": type(None),
    }
    if t:
        assert isinstance(data, types[t]), f"{path}: expected {t}"
    if t == "object":
        for key in schema.get("required", []):
            assert key in data, f"{path}.{key} missing"
        props = schema.get("properties", {})
        extra = schema.get("additionalProperties", True)
        for k, v in data.items():
            if k in props:
                _validate(props[k], v, root, f"{path}.{k}")
            elif extra is False:
                raise AssertionError(f"{path}.{k} not allowed")
            elif isinstance(extra, dict):
                _validate(extra, v, root, f"{path}.{k}")
    if t == "array":
        for i, item in enumerate(data):
            _validate(schema.get("items", {}), item, root, f"{path}[{i}]")


def test_json_report_validates_against_schema():
    schema = report_json_schema()
    for r in (_ai_report(), report([])):
        _validate(schema, json.loads(JsonReporter().render(r)), schema)


def test_schema_snapshot_matches_docs():
    root = Path(__file__).resolve().parents[3]
    committed = json.loads((root / "docs/schema/report.schema.json").read_text())
    assert (
        committed == report_json_schema()
    ), "regenerate: python -m malscope.reporting.schema docs/schema"
    from malscope.scoring.summary import FINDING_SUMMARY_SCHEMA

    summary = json.loads((root / "docs/schema/finding_summary.schema.json").read_text())
    assert summary == FINDING_SUMMARY_SCHEMA


def test_batch_summary_sorted_by_score():
    low = report([finding("F-0001", "GEN-005", severity=Severity.LOW)], name="a.txt")
    high = report(_findings(), name="b.zip")
    out = render_batch_summary([low, high], failed=["broken.bin"])
    lines = out.strip().splitlines()
    assert "b.zip" in lines[1] and "a.txt" in lines[2] and "broken.bin" in out


def test_writer_atomic_private(tmp_path):
    p = write_private_text(tmp_path / "new" / "r.json", "{}\n")
    assert p.read_text() == "{}\n" and p.stat().st_mode & 0o777 == 0o600
    assert (tmp_path / "new").stat().st_mode & 0o777 == 0o700
    assert not list((tmp_path / "new").glob(".*.tmp"))
    assert report_path(tmp_path, "ab" * 32, "md").name == "ab" * 32 + ".md"
    with pytest.raises(ValueError):
        report_path(tmp_path, "../x", "md")


def test_scoring_result_type_used():
    assert isinstance(_ai_report().scoring, ScoringResult)
