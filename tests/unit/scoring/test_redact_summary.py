"""Redaction (AIS §3.4), payload budget/prioritisation (§3.5), privacy (AC-15, ST-65)."""

from __future__ import annotations

import base64
import dataclasses
import json
import os
import typing

import pytest
from factories import artifact, finding, scoring_input

from malscope.config.schema import AIConfig, RedactionConfig
from malscope.core.enums import EvidenceForm, ScoreCategory, Severity
from malscope.scoring.deterministic import DeterministicScorer
from malscope.scoring.injection import scan_findings
from malscope.scoring.providers.base import ProviderRequest
from malscope.scoring.redact import Redactor
from malscope.scoring.summary import FINDING_SUMMARY_SCHEMA, FindingSummaryBuilder

ORG = RedactionConfig(org_keywords=("acmecorp",), internal_domains=("corp.acme.example",))


@pytest.mark.parametrize(
    ("raw", "expected", "category"),
    [
        ("mail ahmet@corp.com.tr now", "mail a***@c***.com.tr now", "email"),
        (r"C:\Users\ahmet.yilmaz\AppData\x.exe", r"C:\Users\<USER>\AppData\x.exe", "user_path"),
        ("/home/analyst/.ssh/id", "/home/<USER>/.ssh/id", "user_path"),
        ("/Users/jane/Desktop", "/Users/<USER>/Desktop", "user_path"),
        (r"login CORP\jdoe ok", "login <USER> ok", "username"),
        ("ticket jdoe@CORP.EXAMPLE", "ticket <USER>", "username"),
        ("host 10.1.2.3 and 192.168.0.9", "host <INTERNAL_IP> and <INTERNAL_IP>", "internal_ip"),
        ("lo 127.0.0.1 cg 100.64.1.1", "lo <INTERNAL_IP> cg <INTERNAL_IP>", "internal_ip"),
        ("made by AcmeCorp team", "made by <ORG> team", "org"),
        ("srv1.corp.acme.example", "<INTERNAL_HOST>", "internal_host"),
        ("call +90 532 123 45 67", "call <PHONE>", "phone"),
        ("cc 4111 1111 1111 1111", "cc <CARD>", "card"),
        ("password=Hunter2xyz", "password=<SECRET:len=10>", "secret"),
        (
            "Authorization: Bearer abcdefghijkl",
            "Authorization: bearer <SECRET:len=12>".replace("bearer", "Bearer"),
            "secret",
        ),
        (
            "key AKIAABCDEFGHIJKLMNOP",  # secret-scan: allow (test canary)
            "key <SECRET:len=20>",
            "secret",
        ),
        ("jwt eyJhbGciOiJIUzI1.eyJzdWIiOiIxMjM0.c2lnbmF0dXJl", "jwt <SECRET:len=46>", "secret"),
        (
            "get https://evil.example/a.php?token=XYZ#frag",
            "get hxxps://evil[.]example/a.php",
            "url_query",
        ),
        ("ping 8.8.8.8", "ping 8[.]8[.]8[.]8", None),
        ("rtlo inv\u202efdp.exe", "rtlo inv\\u{202E}fdp.exe", None),
        (r"HKCU\Software\Run", r"HKCU\Software\Run", None),
    ],
)
def test_redaction_rules(raw, expected, category):
    r = Redactor(ORG)
    out = r.redact(raw)
    assert out == expected
    if category:
        assert r.counts[category] >= 1
    assert Redactor(ORG).redact(out) == out  # idempotent


def test_redaction_never_leaves_clickable_urls():
    out = Redactor().redact("x http://a.example/p y https://b.example z ftp://c.example")
    assert "http://" not in out and "https://" not in out and "ftp://" not in out


def test_leak_check_fail_closed_with_disabled_step():
    """ST-66: a disabled masking step must be caught by the final audit."""
    r = Redactor(ORG, disabled_steps=("internal_ip", "user_path", "org"))
    strings = [r.redact(r"10.1.2.3 C:\Users\ahmet.yilmaz\x acmecorp")]
    assert set(r.leak_check(strings)) == {"internal_ip", "user_path", "org"}
    assert Redactor(ORG).leak_check([Redactor(ORG).redact(r"10.1.2.3 C:\Users\a\x acmecorp")]) == ()


def test_leak_check_secret_and_home():
    r = Redactor(extra_secrets=("sk-ant-TEST-CANARY-0000",), home_dirs=("/home/analyst",))
    assert r.redact("k=sk-ant-TEST-CANARY-0000").count("CANARY") == 0
    assert "secret" in r.leak_check(["zz"], serialized="..sk-ant-TEST-CANARY-0000..")


# ------------------------------------------------------------------------------------
def _build(inp, ai=None, redaction=ORG):
    det = DeterministicScorer().score(inp.findings, inp.check_stats)
    return FindingSummaryBuilder(ai or AIConfig(), Redactor(redaction)).build(
        inp, det, scan_findings(inp.findings)
    )


def test_ac15_privacy_and_no_raw_bytes():
    rnd = os.urandom(64)
    blob_hex = rnd.hex()
    blob_b64 = base64.b64encode(rnd).decode()
    blob_latin = rnd.decode("latin-1")
    f = finding(
        "F-0001",
        "SCR-005",
        severity=Severity.CRITICAL,
        evidence=[
            r"user ahmet@corp.com.tr C:\Users\ahmet.yilmaz\AppData 10.1.2.3 acmecorp "
            "https://evil.example/a?token=SECRET123",
        ],
    )
    raw_bytes = dataclasses.replace(
        f.evidence[0], form=EvidenceForm.BYTES, value=blob_b64, hex_preview=blob_hex[:96]
    )
    f = dataclasses.replace(f, evidence=(*f.evidence, raw_bytes))
    s = _build(scoring_input([f]))
    text = s.summary_json
    assert s.size_bytes <= 32_768 and len(text.encode()) == s.size_bytes
    for needle in (
        "ahmet@corp.com.tr",
        "ahmet.yilmaz",
        "10.1.2.3",
        "acmecorp",
        "SECRET123",
        "token=",
    ):
        assert needle not in text
    assert blob_hex not in text and blob_b64 not in text and blob_latin not in text
    assert s.leaks == ()
    assert s.redactions["email"] >= 1 and s.redactions["internal_ip"] >= 1


def test_no_bytes_typed_fields_in_payload_models():
    for cls in (ProviderRequest,):
        hints = typing.get_type_hints(cls)
        assert all("bytes" not in str(t) for t in hints.values())


def test_budget_flood_keeps_criticals_pi14():
    floods = [
        finding(
            f"F-{i:05d}",
            f"GEN-{i % 900:03d}",
            severity=Severity.LOW if i % 2 else Severity.INFO,
            category=list(ScoreCategory)[i % 5],
            evidence=["A" * 400],
        )
        for i in range(3, 5003)
    ]
    crits = [
        finding("F-00001", "SCR-005", severity=Severity.CRITICAL, evidence=["X" * 2000]),
        finding("F-00002", "SCR-004", severity=Severity.CRITICAL, category=ScoreCategory.DELIVERY),
    ]
    inp = scoring_input([*floods, *crits])
    s = _build(inp)
    assert s.size_bytes <= 32_768
    assert {"F-00001", "F-00002"} <= set(s.sent_ids)
    assert s.omitted_count == len(inp.findings) - len(s.sent_ids)
    assert sum(s.omitted_by_severity.values()) == s.omitted_count
    payload = json.loads(s.summary_json)
    sent = {e["id"]: e for e in payload["findings"]}
    assert all(len(ev.get("untrusted", "")) <= 256 for e in sent.values() for ev in e["evidence"])
    # determinism: same input -> same payload hash
    assert _build(inp).sha256 == s.sha256


def test_small_budget_shrinks_mandatory_evidence_never_drops_critical():
    crits = [
        finding(f"F-{i:04d}", f"SCR-{i:03d}", severity=Severity.CRITICAL, evidence=["Z" * 500] * 5)
        for i in range(1, 25)
    ]
    s = _build(scoring_input(crits), ai=AIConfig(max_payload_bytes=4096))
    assert set(s.sent_ids) == {f.id for f in crits}
    assert any(fl.startswith("evidence_shrunk") for fl in s.flags)


def test_round_robin_category_diversity():
    structure = [
        finding(
            f"F-{i:04d}", f"PE-{i:03d}", severity=Severity.HIGH, category=ScoreCategory.STRUCTURE
        )
        for i in range(1, 41)
    ]
    delivery = finding(
        "F-0100", "GEN-001", severity=Severity.MEDIUM, category=ScoreCategory.DELIVERY
    )
    s = _build(scoring_input([*structure, delivery]), ai=AIConfig(max_findings_sent=5))
    assert "F-0100" in s.sent_ids and len(s.sent_ids) == 5


def test_payload_shape_matches_documented_schema():
    inp = scoring_input(
        [finding("F-0001", "SCR-005", severity=Severity.CRITICAL)],
        artifacts=(artifact(), artifact("A-0002", name="a.lnk", depth=1, parent="A-0001")),
    )
    payload = json.loads(_build(inp).summary_json)
    props = FINDING_SUMMARY_SCHEMA["properties"]
    assert set(payload) <= set(props) and set(FINDING_SUMMARY_SCHEMA["required"]) <= set(payload)
    for entry in payload["findings"]:
        assert set(entry) <= set(props["findings"]["items"]["properties"])
    assert payload["schema"] == "malscope.finding_summary/1"


def test_send_hashes_and_share_deterministic_switches():
    inp = scoring_input([finding()])
    p = json.loads(
        _build(inp, ai=AIConfig(send_hashes=False, share_deterministic=False)).summary_json
    )
    assert "sha256" not in p["sample"] and "deterministic" not in p
