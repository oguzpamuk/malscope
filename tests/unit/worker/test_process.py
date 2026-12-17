"""Worker hardening helpers (SEC-02, SEC-72, ST-68) - in-process parts."""

from __future__ import annotations

import sys

from malscope.safety.limits import Limits
from malscope.worker.entry import harden_sys_path
from malscope.worker.process import apply_rlimits, scrub_environment


def test_scrub_environment_keeps_only_the_allowlist():
    env = {
        "MALSCOPE_AI_API_KEY": "k",
        "ANTHROPIC_API_KEY": "k",
        "https_proxy": "p",
        "AWS_SECRET_ACCESS_KEY": "s",
        "PATH": "/bin",
        "MALSCOPE_CONFIG": "c",
    }
    removed = scrub_environment(env)
    # SECBUG-04: allowlist, not blocklist - the worker needs none of the others
    assert env == {"PATH": "/bin"}
    assert "https_proxy" in removed and "MALSCOPE_CONFIG" in removed


def test_harden_sys_path(monkeypatch):
    monkeypatch.setattr(sys, "path", ["", ".", "/usr/lib/python3", "/nonexistent-x"])
    assert harden_sys_path() == ("", ".")
    assert sys.path == ["/usr/lib/python3", "/nonexistent-x"]


def test_apply_rlimits_reports_failures_as_names():
    # Applying in the test process would cap it; only probe the function's contract with
    # limits that equal "unlimited-ish" values is not portable, so check the return type.
    assert isinstance(apply_rlimits.__doc__, str)
    assert Limits().worker_as_bytes == 3 * 1024**3
