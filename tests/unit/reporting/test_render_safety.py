"""safety.render / defang / secrets (SEC-50..56, SEC-71): context escaping properties."""

from __future__ import annotations

import logging
import random
import re

import pytest

from malscope.safety.defang import defang, refang
from malscope.safety.render import for_csv, for_html, for_markdown, for_terminal
from malscope.safety.secrets import SecretRedactingFilter, SecretValue, redact_secrets

ST40 = [
    "\x1b[2J\x1b[H",
    "\x1b]0;PWNED\x07",
    "\x1b]52;c;cm0gLXJmIH4=\x07",
    "\x1b]8;;http://evil.example\x07click\x1b]8;;\x07",
    "\x9b31m",
    "ok\rFAKE",
    "abc\b\b\b",
    "invoice‮fdp.exe",
    "zero​width﻿",
]
_FORBIDDEN = re.compile("[\x00-\x1f\x7f\x80-\x9f‪-‮⁦-⁩​-‏﻿]")


@pytest.mark.parametrize("value", ST40)
def test_terminal_escapes_control_sequences(value):
    out = for_terminal(value)
    assert not _FORBIDDEN.search(out)


def test_terminal_random_fuzz():
    rng = random.Random(7)  # noqa: S311 - test data
    for _ in range(300):
        s = "".join(
            chr(rng.choice([rng.randint(0, 0x3FF), 0x1B, 0x9B, 0x202E, 0x200B])) for _ in range(40)
        )
        out = for_terminal(s, 50)
        assert not _FORBIDDEN.search(out) and len(out) <= 50 + len("…[+999]")


def test_terminal_literal_rich_markup_st42():
    assert for_terminal("[bold red]X[/]") == "[bold red]X[/]"


@pytest.mark.parametrize(
    "value",
    [
        "<script>alert(1)</script>",
        '"><img src=x onerror=alert(1)>',
        "</code></pre><script>",
        "{{7*7}}",
    ],
)
def test_html_escape_st43(value):
    out = for_html(value)
    assert "<" not in out and ">" not in out and '"' not in out


@pytest.mark.parametrize(
    "value",
    [
        "![x](http://canary.invalid/b.png)",
        "[ok](javascript:alert(1))",
        "a ``` b ```` c",
        "| a | b |",
        "x\ny",
    ],
)
def test_markdown_inline_st44(value):
    out = for_markdown(value)
    run = max(len(m) for m in re.findall(r"`+", out))
    assert out.startswith("`" * run) and out.endswith("`" * run)
    inner = out[run:-run]
    assert "\n" not in out
    assert "](" not in inner.replace("\\](", "")  # bracket escaped -> no link syntax
    assert re.search(r"(?<!\\)\|", inner) is None
    assert "`" * run not in inner


def test_markdown_block_fence_longer_than_content():
    out = for_markdown("a\n````\nb", "block")
    assert out.startswith("`````text\n") and out.endswith("\n`````")


def test_csv_formula_injection():
    assert for_csv("=cmd|' /C calc'!A0").startswith("'")
    assert for_csv("\tx").startswith("'")
    assert for_csv("plain") == "plain"


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("https://evil.example/a?token=X", "hxxps://evil[.]example/a?token=X"),
        ("ftp://files.example/x", "fxp://files[.]example/x"),
        ("1.2.3.4", "1[.]2[.]3[.]4"),
        ("user@evil.example", "user[@]evil[.]example"),
        ("visit xn--80ak6aa92e.com now", "visit xn--80ak6aa92e[.]com now"),
        ("run powershell.exe now", "run powershell.exe now"),
        ("version 10.0.19041", "version 10.0.19041"),
    ],
)
def test_defang_st46(raw, expected):
    assert defang(raw) == expected


def test_defang_idempotent_and_refang_roundtrip():
    rng = random.Random(3)  # noqa: S311 - test data
    samples = [
        "https://a.example/b",
        "x@y.example",
        "8.8.8.8",
        "evil.example",
        "http://1.2.3.4:80/x",
    ]
    for _ in range(200):
        s = " ".join(rng.choice(samples) for _ in range(3))
        d = defang(s)
        assert defang(d) == d
        assert defang(refang(d)) == d
        assert "http://" not in d and "https://" not in d


def test_secret_value_never_leaks():
    s = SecretValue("sk-ant-TEST-CANARY-XYZ123", "MALSCOPE_AI_API_KEY")
    assert "CANARY" not in repr(s) and "CANARY" not in str(s) and "CANARY" not in f"{s}"
    assert s.reveal().endswith("XYZ123") and len(s.variants()) == 3
    with pytest.raises(ValueError):
        SecretValue("")


def test_redact_secrets_and_filter():
    s = SecretValue("sk-ant-TEST-CANARY-XYZ123")
    text = "key sk-ant-TEST-CANARY-XYZ123 Authorization: Bearer abc x-api-key: zzz"
    out = redact_secrets(text, s.variants())
    assert "CANARY" not in out and "abc" not in out and "zzz" not in out
    rec = logging.LogRecord(
        "t", logging.INFO, __file__, 1, "using %s", ("sk-ant-TEST-CANARY-XYZ123",), None
    )
    SecretRedactingFilter([s]).filter(rec)
    assert "CANARY" not in rec.getMessage()
