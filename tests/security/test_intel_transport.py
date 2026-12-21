"""Threat-intelligence HTTPS transport against a local TLS server (no internet).

A throw-away CA and server certificate are generated with ``openssl`` (the test
is skipped without it). Verifies: TLS is verified, redirects are not followed,
answers are size-capped, timeouts raise ``TimeoutError``, the API key travels
only in its header and plain http / other methods are refused.
"""

from __future__ import annotations

import shutil
import ssl
import subprocess  # noqa: TID251 - test harness only: generates throw-away certificates
import threading
import time
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from malscope.scoring.providers.intel_http import MAX_RESPONSE_BYTES, https_request

pytestmark = pytest.mark.skipif(shutil.which("openssl") is None, reason="openssl not installed")

_CA_CNF = """[req]
distinguished_name=dn
x509_extensions=v3_ca
prompt=no
[dn]
CN=malscope-test-ca
[v3_ca]
basicConstraints=critical,CA:TRUE
keyUsage=critical,keyCertSign,cRLSign
subjectKeyIdentifier=hash
"""
_LEAF_EXT = (
    "basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\n"
    "extendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost,IP:127.0.0.1\n"
    "authorityKeyIdentifier=keyid\nsubjectKeyIdentifier=hash\n"
)
SEEN: list[dict[str, str]] = []


def _openssl(*args: str, cwd: Path) -> None:
    exe = shutil.which("openssl") or "openssl"
    subprocess.run([exe, *args], cwd=cwd, check=True, capture_output=True)  # noqa: S603


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *args: object) -> None:
        return

    def _send(self, code: int, body: bytes, extra: dict[str, str] | None = None) -> None:
        self.send_response(code)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        SEEN.append({"path": self.path, **{k.lower(): v for k, v in self.headers.items()}})
        if self.path == "/redirect":
            self._send(302, b"", {"Location": "https://127.0.0.1:1/elsewhere"})
        elif self.path == "/big":
            self._send(200, b"A" * (MAX_RESPONSE_BYTES + 4096))
        elif self.path == "/slow":
            time.sleep(3)
            self._send(200, b"{}")
        else:
            self._send(200, b'{"ok": true}')


@pytest.fixture(scope="module")
def server(tmp_path_factory: pytest.TempPathFactory) -> Iterator[tuple[str, Path]]:
    d = tmp_path_factory.mktemp("tls")
    (d / "ca.cnf").write_text(_CA_CNF, encoding="utf-8")
    (d / "ext.cnf").write_text(_LEAF_EXT, encoding="utf-8")
    _openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "ca.key", "-out",
             "ca.pem", "-days", "1", "-config", "ca.cnf", cwd=d)  # fmt: skip
    _openssl("req", "-newkey", "rsa:2048", "-nodes", "-keyout", "srv.key", "-out", "srv.csr",
             "-subj", "/CN=localhost", cwd=d)  # fmt: skip
    _openssl("x509", "-req", "-in", "srv.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
             "-CAcreateserial", "-out", "srv.pem", "-days", "1", "-extfile", "ext.cnf",
             cwd=d)  # fmt: skip
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(d / "srv.pem", d / "srv.key")
    httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    yield f"https://localhost:{httpd.server_address[1]}", d / "ca.pem"
    httpd.shutdown()


@pytest.fixture
def trusted(server: tuple[str, Path], monkeypatch: pytest.MonkeyPatch) -> str:
    base, ca = server
    for var in ("HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("SSL_CERT_FILE", str(ca))
    return base


def test_get_with_key_header(trusted: str) -> None:
    SEEN.clear()
    resp = https_request("GET", trusted + "/api", {"x-apikey": "k-123"}, None, 5)
    assert resp.status == 200 and resp.body == b'{"ok": true}'
    assert SEEN[-1]["x-apikey"] == "k-123" and "k-123" not in SEEN[-1]["path"]


def test_redirect_is_returned_not_followed(trusted: str) -> None:
    SEEN.clear()
    resp = https_request("GET", trusted + "/redirect", {"x-apikey": "k"}, None, 5)
    assert resp.status == 302 and [s["path"] for s in SEEN] == ["/redirect"]


def test_answer_is_size_capped(trusted: str) -> None:
    resp = https_request("GET", trusted + "/big", {}, None, 5)
    assert len(resp.body) == MAX_RESPONSE_BYTES + 1


def test_timeout(trusted: str) -> None:
    with pytest.raises(TimeoutError):
        https_request("GET", trusted + "/slow", {}, None, 0.5)


def test_untrusted_certificate_is_refused(server: tuple[str, Path], monkeypatch) -> None:
    base, _ = server
    for var in ("HTTPS_PROXY", "https_proxy", "SSL_CERT_FILE"):
        monkeypatch.delenv(var, raising=False)
    with pytest.raises(ConnectionError):
        https_request("GET", base + "/api", {}, None, 5)


def test_plain_http_and_other_methods_refused() -> None:
    with pytest.raises(ConnectionError):
        https_request("GET", "http://localhost:1/", {}, None, 1)
    with pytest.raises(ValueError, match="unsupported method"):
        https_request("PUT", "https://localhost:1/", {}, None, 1)
