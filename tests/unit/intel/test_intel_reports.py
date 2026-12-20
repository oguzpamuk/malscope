"""Threat-intelligence section in the console / Markdown / HTML / JSON reports.

Provider answers are untrusted: a hostile label must be escaped like any
sample-derived text, and HTML/Markdown keep their no-links rule.
"""

from __future__ import annotations

import json
from dataclasses import replace

from factories import finding, report

from malscope.core.enums import IntelStatus, IntelVerdict, Severity
from malscope.core.models import IntelIndicator, IntelResult, Report, ThreatIntel
from malscope.core.serde import from_jsonable
from malscope.reporting.console import ConsoleReporter
from malscope.reporting.html import HtmlReporter
from malscope.reporting.json_report import JsonReporter
from malscope.reporting.markdown import MarkdownReporter

EVIL = "\x1b[2J<script>alert(1)</script> [x](javascript:alert(1)) `|` https://evil.example/a"
V = IntelVerdict


def _report() -> Report:
    rep = report([finding("F-0001", "SCR-005", severity=Severity.CRITICAL)])
    ti = ThreatIntel(
        IntelStatus.DONE,
        providers=("virustotal", "urlhaus"),
        indicators=(
            IntelIndicator(
                "url",
                "http://update-cdn-check.ru/stage2.ps1",
                "SCR-005, critical",
                V.NOT_FOUND,
                (IntelResult("virustotal", V.NOT_FOUND), IntelResult("urlhaus", V.NOT_FOUND)),
            ),
            IntelIndicator(
                "hash",
                rep.target.sha256_before,
                "submitted file",
                V.MALICIOUS,
                (
                    IntelResult(
                        "virustotal",
                        V.MALICIOUS,
                        41,
                        62,
                        EVIL,
                        "https://www.virustotal.com/gui/file/" + rep.target.sha256_before,
                    ),
                    IntelResult("urlhaus", V.SKIPPED, note="time budget exhausted"),
                ),
            ),
        ),
        not_selected=3,
    )
    return replace(rep, threat_intel=ti)


def test_console_section_order_and_escaping():
    out = ConsoleReporter(color=False).render(_report())
    assert "\x1b" not in out and "<script>" in out  # visible, inert text in a terminal
    intel = out[out.index("Intel      : ") :]
    assert intel.startswith(
        "Intel      : 2 indicator(s) looked up · 1 MALICIOUS · 1 not found"
        " (VirusTotal, URLhaus) · 3 other IOC(s) not looked up"
    )
    lines = intel.splitlines()
    assert lines[1].lstrip().startswith("MALICIOUS")  # worst first
    assert "VirusTotal 41/62 (" in lines[2]
    assert "URLhaus skipped (time budget exhausted)" in lines[2]
    assert "hxxp://update-cdn-check[.]ru/stage2.ps1" in intel  # defanged


def test_markdown_and_html_have_no_links_and_escape_labels():
    md = MarkdownReporter().render(_report())
    html = HtmlReporter().render(_report())
    for doc in (md, html):
        assert "Threat intelligence (passive lookups)" in doc
        assert "virustotal.com/gui" not in doc  # permalinks only in JSON
        assert "Provider permalinks are in the JSON report." in doc
    assert "<script>" not in html and "href=" not in html
    assert "[x](javascript:" not in md and "\\[x\\](javascript:" in md  # escaped, inert


def test_json_roundtrip_keeps_links():
    text = JsonReporter().render(_report())
    doc = json.loads(text)
    ti = doc["threat_intel"]
    assert ti["status"] == "done" and ti["indicators"][1]["results"][0]["detections"] == 41
    assert ti["indicators"][1]["results"][0]["link"].startswith("https://www.virustotal.com/gui/")
    back = from_jsonable(Report, doc)
    assert back.threat_intel == _report().threat_intel


def test_not_run_status_line():
    rep = replace(
        report([]),
        threat_intel=ThreatIntel(IntelStatus.NO_API_KEYS, "no API key set (MALSCOPE_VT_API_KEY)"),
    )
    out = ConsoleReporter().render(rep)
    assert "Intel      : not used: no API key set (MALSCOPE_VT_API_KEY)" in out
    assert "Intel" not in ConsoleReporter().render(report([]))
