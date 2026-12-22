"""API key storage (``malscope.credentials``) and ``malscope auth``.

No real credential store is touched: the keyring is replaced by an in-memory
fake (or disabled) and the fallback file lives under ``tmp_path``.
"""

from __future__ import annotations

import stat
import sys
from pathlib import Path

import pytest

from malscope import credentials
from malscope.cli import main
from malscope.config.schema import AIConfig, resolve_api_key
from malscope.intel.service import take_intel_keys


class MemoryKeyring:
    def __init__(self) -> None:
        self.data: dict[tuple[str, str], str] = {}

    def get_password(self, service: str, user: str) -> str | None:
        return self.data.get((service, user))

    def set_password(self, service: str, user: str, value: str) -> None:
        self.data[(service, user)] = value

    def delete_password(self, service: str, user: str) -> None:
        del self.data[(service, user)]


@pytest.fixture(autouse=True)
def isolated(monkeypatch, tmp_path):
    for p in credentials.PROVIDERS.values():
        monkeypatch.delenv(p.env, raising=False)
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    monkeypatch.setenv("APPDATA", str(tmp_path))
    monkeypatch.setattr(credentials, "_keyring", lambda: None)


def test_file_fallback_is_private_and_round_trips(tmp_path):
    assert credentials.lookup("ai") == (None, "none")
    where = credentials.store("ai", "test-key-file-1234567890")
    assert where == str(tmp_path / "malscope" / "credentials.json")
    if sys.platform != "win32":
        assert stat.S_IMODE(Path(where).stat().st_mode) == 0o600
        assert stat.S_IMODE(Path(where).parent.stat().st_mode) == 0o700
    assert credentials.lookup("ai") == ("test-key-file-1234567890", "file")
    credentials.store("virustotal", "vt-key-file-0987654321")
    assert credentials.delete("ai") == [where]
    assert credentials.lookup("virustotal")[0] == "vt-key-file-0987654321"
    assert credentials.delete("virustotal") == [where]
    assert not Path(where).exists()


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX permissions")
def test_loose_directory_is_tightened(tmp_path):
    d = tmp_path / "malscope"
    d.mkdir(mode=0o755)
    d.chmod(0o755)
    credentials.store("ai", "test-key-file-1234567890")
    assert stat.S_IMODE(d.stat().st_mode) == 0o700


def test_keychain_is_preferred_and_cleans_old_file(monkeypatch):
    path = credentials.store("ai", "old-key-in-file-0000")
    kr = MemoryKeyring()
    monkeypatch.setattr(credentials, "_keyring", lambda: kr)
    assert credentials.store("ai", "test-key-new-99999999") == "keychain"
    assert not Path(path).exists()  # no stale copy left on disk
    assert kr.data == {("malscope", "ai"): "test-key-new-99999999"}
    assert credentials.lookup("ai") == ("test-key-new-99999999", "keychain")
    assert credentials.delete("ai") == ["keychain"]
    assert credentials.lookup("ai") == (None, "none")


def test_environment_variable_wins(monkeypatch):
    credentials.store("ai", "stored-key-aaaa-bbbb")
    monkeypatch.setenv("MALSCOPE_AI_API_KEY", "env-key-cccc-dddd")
    assert credentials.lookup("ai") == ("env-key-cccc-dddd", "env")


def test_damaged_or_huge_file_is_ignored(tmp_path):
    f = tmp_path / "malscope" / "credentials.json"
    f.parent.mkdir()
    f.write_text("{broken", encoding="utf-8")
    assert credentials.lookup("ai") == (None, "none")
    f.write_text('{"ai": ' + '"' + "x" * 70000 + '"}', encoding="utf-8")
    assert credentials.lookup("ai") == (None, "none")


def test_key_shape_and_mask():
    assert credentials.looks_like_key("sk-ant-api03-abcdefghijklmnop")  # secret-scan: allow
    for bad in ("", "short", "has space in the key value", "x" * 600, "abc\x00defghijklmnopq"):
        assert not credentials.looks_like_key(bad)
    assert credentials.mask("abcdefghijklmnop1234") == "…1234"
    assert credentials.mask("short") == "…"


def test_scan_resolution_uses_the_store_only_when_asked(monkeypatch):
    credentials.store("ai", "stored-ai-key-123456")
    credentials.store("virustotal", "stored-vt-key-123456")
    assert resolve_api_key(AIConfig(), environ={}) == (None, "no_api_key")
    key, source = resolve_api_key(AIConfig(), environ={}, use_store=True)
    assert (key, source) == ("stored-ai-key-123456", "credentials_file")
    env = {"MALSCOPE_AI_API_KEY": "env-ai-key-7890123"}
    assert resolve_api_key(AIConfig(), environ=env, use_store=True)[0] == "env-ai-key-7890123"
    assert take_intel_keys({}) == {}
    keys = take_intel_keys({}, use_store=True)
    assert list(keys) == ["MALSCOPE_VT_API_KEY"]
    assert keys["MALSCOPE_VT_API_KEY"].reveal() == "stored-vt-key-123456"


def test_cli_status_never_prints_the_key(capsys):
    credentials.store("virustotal", "vt-secret-value-ABCD1234")
    assert main(["auth", "status"]) == 0
    out = capsys.readouterr().out
    assert "vt-secret-value" not in out and "…1234" in out
    assert "ai          not set" in out


def test_cli_login_refuses_without_a_terminal(monkeypatch, capsys):
    monkeypatch.setattr(sys.stdin, "isatty", lambda: False)
    assert main(["auth", "login", "--provider", "virustotal"]) == 2
    assert "interactive terminal" in capsys.readouterr().err
    assert credentials.lookup("virustotal") == (None, "none")


def test_cli_login_hidden_prompt_and_logout(monkeypatch, capsys):
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr("getpass.getpass", lambda prompt="": "  abuse-key-0123456789abcd  ")
    assert main(["auth", "login", "--provider", "abusech"]) == 0
    out = capsys.readouterr().out
    assert "abuse-key" not in out and "only your account can read" in out
    assert credentials.lookup("abusech")[0] == "abuse-key-0123456789abcd"
    monkeypatch.setattr("getpass.getpass", lambda prompt="": "not a key")
    assert main(["auth", "login", "--provider", "abusech"]) == 2
    assert credentials.lookup("abusech")[0] == "abuse-key-0123456789abcd"  # unchanged
    assert main(["auth", "logout", "--provider", "abusech"]) == 0
    assert credentials.lookup("abusech") == (None, "none")


def test_key_is_not_a_cli_argument(capsys):
    assert main(["auth", "login", "--provider", "ai", "--key", "sk-ant-x"]) == 2
    assert "unrecognized arguments" in capsys.readouterr().err
    assert credentials.lookup("ai") == (None, "none")
