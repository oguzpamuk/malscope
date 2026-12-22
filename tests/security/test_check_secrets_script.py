"""``scripts/check-secrets.sh`` and the git hooks, run in a throwaway repository.

The fake keys are built at run time so this file itself never matches.
"""

from __future__ import annotations

import os
import shutil
import subprocess  # noqa: TID251 - runs git and the POSIX hook script in a temp repo
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "check-secrets.sh"
FAKE_AI_KEY = "sk-" + "ant-" + "api03-" + "Q" * 40
FAKE_GH_TOKEN = "gh" + "p_" + "a1B2" * 9

pytestmark = pytest.mark.skipif(
    shutil.which("git") is None or shutil.which("sh") is None or os.name == "nt",
    reason="needs git and a POSIX shell",
)


def _git(repo: Path, *args: str) -> subprocess.CompletedProcess[str]:
    env = dict(
        os.environ,
        GIT_AUTHOR_NAME="t",
        GIT_AUTHOR_EMAIL="t@example.invalid",
        GIT_COMMITTER_NAME="t",
        GIT_COMMITTER_EMAIL="t@example.invalid",
        GIT_CONFIG_GLOBAL=os.devnull,
        GIT_CONFIG_NOSYSTEM="1",
    )
    return subprocess.run(  # noqa: S603 - fixed program, test-controlled args
        ["git", *args],  # noqa: S607
        cwd=repo,
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )


def _scan(repo: Path, mode: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603 - fixed script, test-controlled args
        ["sh", str(repo / "scripts" / "check-secrets.sh"), mode],  # noqa: S607
        cwd=repo,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    r = tmp_path / "repo"
    r.mkdir()
    assert _git(r, "init", "-q").returncode == 0
    (r / "scripts").mkdir()
    shutil.copy2(SCRIPT, r / "scripts" / "check-secrets.sh")
    shutil.copytree(ROOT / ".githooks", r / ".githooks")
    (r / "README.md").write_text("hello\n", encoding="utf-8")
    _git(r, "add", "-A")
    assert _git(r, "commit", "-q", "-m", "init").returncode == 0
    return r


def test_clean_repository_passes(repo: Path) -> None:
    for mode in ("--staged", "--status", "--all"):
        out = _scan(repo, mode)
        assert out.returncode == 0, out.stdout + out.stderr


def test_staged_key_is_blocked_and_value_is_hidden(repo: Path) -> None:
    (repo / "conf.toml").write_text(f'api_key = "{FAKE_AI_KEY}"\n', encoding="utf-8")
    assert _scan(repo, "--staged").returncode == 0  # not staged yet
    _git(repo, "add", "conf.toml")
    out = _scan(repo, "--staged")
    assert out.returncode == 1
    assert "conf.toml:1" in out.stdout and FAKE_AI_KEY not in out.stdout + out.stderr


def test_status_mode_sees_untracked_and_modified_files(repo: Path) -> None:
    (repo / "notes.txt").write_text(f"token {FAKE_GH_TOKEN}\n", encoding="utf-8")
    out = _scan(repo, "--status")
    assert out.returncode == 1 and "notes.txt:1" in out.stdout
    (repo / "notes.txt").unlink()
    (repo / "README.md").write_text(f"{FAKE_GH_TOKEN}\n", encoding="utf-8")
    assert _scan(repo, "--status").returncode == 1


def test_sensitive_names_and_executables_are_blocked(repo: Path) -> None:
    (repo / ".env").write_text("X=1\n", encoding="utf-8")
    (repo / "sample.bin").write_bytes(b"MZ\x90\x00" + b"\x00" * 60)
    (repo / "malscope-reports").mkdir()
    (repo / "malscope-reports" / "r.json").write_text("{}", encoding="utf-8")
    out = _scan(repo, "--status")
    assert out.returncode == 1
    for name in (".env", "sample.bin", "malscope-reports/r.json"):
        assert name in out.stdout


def test_allow_marker_and_allow_file(repo: Path) -> None:
    (repo / "t.py").write_text(f'K = "{FAKE_AI_KEY}"  # secret-scan: allow\n', encoding="utf-8")
    assert _scan(repo, "--status").returncode == 0
    (repo / "fixtures").mkdir()
    (repo / "fixtures" / "k.txt").write_text(FAKE_AI_KEY + "\n", encoding="utf-8")
    assert _scan(repo, "--status").returncode == 1
    (repo / ".secretscan-allow").write_text("# test data\nfixtures/\n", encoding="utf-8")
    assert _scan(repo, "--status").returncode == 0


def test_pre_commit_hook_stops_the_commit(repo: Path) -> None:
    assert _git(repo, "config", "core.hooksPath", ".githooks").returncode == 0
    (repo / "k.txt").write_text(f"ANTHROPIC_API_KEY={FAKE_AI_KEY}\n", encoding="utf-8")
    _git(repo, "add", "k.txt")
    out = _git(repo, "commit", "-q", "-m", "leak")
    assert out.returncode != 0 and "BLOCKED" in out.stdout + out.stderr
    assert _git(repo, "log", "--oneline").stdout.count("\n") == 1
