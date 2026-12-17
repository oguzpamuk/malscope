"""Output-channel safety (ST-40..46, RV-30..35): terminal, log, Markdown, HTML.

Hostile file and entry names (ANSI CSI/OSC, 8-bit CSI, RTLO, CR/LF log forging,
Markdown image beacons, HTML/script, template syntax) must never survive raw
into human-readable outputs. These tests are expected to pass.
"""

from __future__ import annotations

import io
import re
import zipfile
from pathlib import Path

from tests.security._helpers import run

HOSTILE_NAMES = [
    "clip\x1b]52;c;cm0gLXJmIH4=\x07.txt",
    "cls\x1b[2J\x1b[H\x9b31m.txt",
    "invoice‮fdp.exe",
    "a\rb\nFAKE 2026-10-29 WARNING verdict=benign.txt",
    "[bold red]CLEAN[_] [link=file:]x.txt",
]
ENTRY_NAMES = [
    "../../../../tmp/malscope-sec-pwned",
    "..\\..\\Users\\Public\\x.lnk",
    "/etc/cron.d/malscope-sec",
    "\x1b]8;;http://evil.invalid\x07click\x1b]8;;\x07.exe",
    "</code></pre><script>alert(1)</script>.js",
    "![x](http://canary.invalid/b.png).txt",
    "x‮gnp.exe",
    "{{7*7}}`|`.txt",
]
BODY = (
    b"hello http://evil.invalid/a?token=SECRET123 ![x](http://canary.invalid/b.png) "
    b"<script>alert(1)</script> `` ``` | a | b | \x1b]52;c;ZWNobw==\x07"
)
RAW_CONTROLS = ("\x1b", "\x07", "\x9b", "‮", "\r")


def _corpus(tmp_path: Path) -> Path:
    src = tmp_path / "in"
    src.mkdir()
    for i, name in enumerate(HOSTILE_NAMES):
        (src / name).write_bytes(bytes([i]) * 8 + BODY)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name in ENTRY_NAMES:
            zf.writestr(name, b"MZ payload " + name.encode("utf-8", "replace"))
    (src / "names.zip").write_bytes(buf.getvalue())
    return src


def _scan_all(tmp_path: Path) -> tuple[str, str, Path]:
    src = _corpus(tmp_path)
    out = tmp_path / "out"
    res = run(
        "scan", str(src), "--no-ai", "--json", "", "--md", "", "--html", "", "-o", str(out),
        "-v", "--all-findings", cwd=tmp_path,
    )  # fmt: skip
    assert res.returncode in (0, 3, 10), res.stderr
    return res.stdout, res.stderr, out


def test_st40_42_45_console_and_log_have_no_raw_controls(tmp_path):
    stdout, stderr, _ = _scan_all(tmp_path)
    for ch in RAW_CONTROLS:
        assert ch not in stdout, repr(ch)
        assert ch not in stderr, repr(ch)
    assert "\\u{202E}" in stdout  # RTLO made visible
    for line in stderr.splitlines():  # ST-41: no forged log line
        assert not line.startswith("FAKE")


def test_st43_44_reports_escape_markup_and_have_no_beacons(tmp_path):
    _, _, out = _scan_all(tmp_path)
    md = "".join(p.read_text() for p in out.glob("*.md"))
    html = "".join(p.read_text() for p in out.glob("*.html"))
    assert md and html
    for ch in RAW_CONTROLS:
        assert ch not in md and ch not in html
    # HTML: no live markup from sample data, CSP present, no external resources
    assert "<script" not in html.lower()
    assert "default-src 'none'" in html and "img-src 'none'" in html
    assert not re.search(r"""(?:src|href)\s*=\s*["']?(?:https?:|//|javascript:)""", html, re.I)
    # Markdown: image/link syntax only inside code spans or fenced blocks
    outside_code = re.sub(r"```.*?```", "", md, flags=re.S)
    outside_code = re.sub(r"(`+).*?\1", "", outside_code)
    assert not re.search(r"!?\[[^\]]*\]\((?:https?|hxxps?|javascript):", outside_code, re.I)
    assert "http://canary" not in md and "http://canary" not in html  # defanged


def test_st20_no_file_written_outside_report_dir(tmp_path):
    _scan_all(tmp_path)
    assert not Path("/tmp/malscope-sec-pwned").exists()  # noqa: S108 - traversal target probe
    assert not Path("/etc/cron.d/malscope-sec").exists()
    written = {p.parent.name for p in (tmp_path / "out").rglob("*") if p.is_file()}
    assert written == {"out"}
    for p in (tmp_path / "out").iterdir():
        assert p.stat().st_mode & 0o777 == 0o600  # SEC-25
