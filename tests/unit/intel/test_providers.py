"""Threat-intelligence providers: request shape and defensive answer parsing.

No network: requests are only built and canned (synthetic) answers parsed.
"""

from __future__ import annotations

import json

import pytest

from malscope.core.enums import IntelVerdict as V
from malscope.intel.providers import PROVIDERS, Thresholds, clean_label, vt_url_id

P = {p.name: p for p in PROVIDERS}
TH = Thresholds()
SHA = "a" * 63 + "b"


def _vt(stats, **attrs):
    return json.dumps({"data": {"attributes": {"last_analysis_stats": stats, **attrs}}}).encode()


def test_every_provider_uses_https_and_never_submits():
    for prov in PROVIDERS:
        for kind in prov.kinds:
            value = {"hash": SHA, "url": "http://bad.example.invalid/a", "domain": "bad.test"}.get(
                kind, "198.51.100.7"
            )
            req = prov.build(kind, value, "KEY")
            assert req.url.startswith("https://")
            assert "KEY" in req.headers.values()
            assert "KEY" not in req.url and (req.body is None or b"KEY" not in req.body)
            if prov.name == "virustotal":
                assert req.method == "GET"  # POST /urls would submit the URL for scanning
            if prov.name == "malwarebazaar":
                assert b"get_info" in (req.body or b"")


def test_vt_url_identifier_and_paths():
    url = "http://bad.example.invalid/a?x=1"
    assert vt_url_id(url) == "aHR0cDovL2JhZC5leGFtcGxlLmludmFsaWQvYT94PTE"
    assert P["virustotal"].build("url", url, "k").url.endswith("/urls/" + vt_url_id(url))
    assert (
        P["virustotal"]
        .build("ipv6", "2a03:2880::1", "k")
        .url.endswith("/ip_addresses/2a03%3A2880%3A%3A1")
    )


@pytest.mark.parametrize(
    ("stats", "verdict", "det", "total"),
    [
        ({"malicious": 41, "suspicious": 1, "undetected": 20}, V.MALICIOUS, 41, 62),
        ({"malicious": 2, "undetected": 60}, V.SUSPICIOUS, 2, 62),
        ({"malicious": 0, "suspicious": 1, "harmless": 60}, V.SUSPICIOUS, 0, 61),
        ({"malicious": 0, "harmless": 70, "undetected": 3}, V.CLEAN, 0, 73),
        ({}, V.NOT_FOUND, 0, 0),
    ],
)
def test_vt_verdicts(stats, verdict, det, total):
    res = P["virustotal"].parse("domain", "bad.test", 200, _vt(stats), TH)
    assert (res.verdict, res.detections, res.total) == (verdict, det, total)
    assert res.link == "https://www.virustotal.com/gui/domain/bad.test"


def test_vt_file_label_and_errors():
    body = _vt(
        {"malicious": 5},
        popular_threat_classification={"suggested_threat_label": "trojan.x\x1b[2J\n"},
    )
    res = P["virustotal"].parse("hash", SHA, 200, body, TH)
    assert res.label == "trojan.x[2J" and res.link.endswith("/gui/file/" + SHA)
    assert P["virustotal"].parse("hash", SHA, 404, b"", TH).verdict is V.NOT_FOUND
    assert P["virustotal"].parse("hash", SHA, 401, b"", TH).note == "API key rejected"
    assert P["virustotal"].parse("hash", SHA, 429, b"", TH).note == "rate limit or quota exceeded"
    for junk in (b"", b"not json", b"[]", b'{"data": 5}', b'{"data":{"attributes":[]}}'):
        assert P["virustotal"].parse("hash", SHA, 200, junk, TH).verdict is V.ERROR


def test_malwarebazaar():
    ok = json.dumps(
        {"query_status": "ok", "data": [{"sha256_hash": SHA, "signature": "AgentTesla"}]}
    )
    res = P["malwarebazaar"].parse("hash", SHA, 200, ok.encode(), TH)
    assert res.verdict is V.MALICIOUS and res.label == "AgentTesla"
    assert res.link == f"https://bazaar.abuse.ch/sample/{SHA}/"
    bad_link = json.dumps({"query_status": "ok", "data": [{"sha256_hash": "../x"}]})
    assert P["malwarebazaar"].parse("hash", SHA, 200, bad_link.encode(), TH).link is None
    nf = P["malwarebazaar"].parse("hash", SHA, 200, b'{"query_status":"hash_not_found"}', TH)
    assert nf.verdict is V.NOT_FOUND
    auth = P["malwarebazaar"].parse("hash", SHA, 200, b'{"query_status":"unknown_auth_key"}', TH)
    assert auth.verdict is V.ERROR and auth.note == "API key rejected"


def test_urlhaus_url_and_host():
    url = json.dumps(
        {"query_status": "ok", "id": "1234", "threat": "malware_download", "url_status": "online"}
    )
    res = P["urlhaus"].parse("url", "http://bad.test/a", 200, url.encode(), TH)
    assert res.verdict is V.MALICIOUS and res.link == "https://urlhaus.abuse.ch/url/1234/"
    assert res.label == "malware_download, online"
    count = b'{"query_status":"ok","url_count":"7"}'
    host = P["urlhaus"].parse("domain", "bad.test", 200, count, TH)
    assert host.detections == 7 and host.link == "https://urlhaus.abuse.ch/host/bad.test/"
    nf = P["urlhaus"].parse("domain", "bad.test", 200, b'{"query_status":"no_results"}', TH)
    assert nf.verdict is V.NOT_FOUND
    assert P["urlhaus"].build("ipv4", "198.51.100.7", "k").url.endswith("/host/")


def test_threatfox_ip_port_matching():
    data = {
        "query_status": "ok",
        "data": [
            {"id": "99", "ioc": "198.51.100.70:443", "malware_printable": "Other"},
            {"id": "42", "ioc": "198.51.100.7:8080", "malware_printable": "Cobalt Strike"},
        ],
    }
    res = P["threatfox"].parse("ipv4", "198.51.100.7", 200, json.dumps(data).encode(), TH)
    assert res.verdict is V.MALICIOUS and res.detections == 1
    assert res.link == "https://threatfox.abuse.ch/ioc/42/" and "Cobalt Strike" in res.label
    only_other = {"query_status": "ok", "data": [data["data"][0]]}
    other = P["threatfox"].parse("ipv4", "198.51.100.7", 200, json.dumps(only_other).encode(), TH)
    assert other.verdict is V.NOT_FOUND
    body = json.loads(P["threatfox"].build("domain", "bad.test", "k").body)
    assert body == {"query": "search_ioc", "search_term": "bad.test", "exact_match": True}
    ip_body = json.loads(P["threatfox"].build("ipv4", "198.51.100.7", "k").body)
    assert ip_body["exact_match"] is False


@pytest.mark.parametrize(
    ("score", "reports", "verdict"),
    [(90, 40, V.MALICIOUS), (30, 3, V.SUSPICIOUS), (5, 2, V.CLEAN), (0, 0, V.NOT_FOUND)],
)
def test_abuseipdb(score, reports, verdict):
    body = json.dumps({"data": {"abuseConfidenceScore": score, "totalReports": reports}})
    res = P["abuseipdb"].parse("ipv4", "198.51.100.7", 200, body.encode(), TH)
    assert res.verdict is verdict and (res.detections, res.total) == (score, 100)


def test_clean_label():
    assert clean_label("x" * 300).endswith("...") and len(clean_label("x" * 300)) == 100
    assert clean_label("\u202egnp.exe") == "gnp.exe"
    assert clean_label(5) is None and clean_label("   ") is None
