"""Shared helpers: in-process CLI runs on harmless, generated hostile samples."""

from __future__ import annotations

import contextlib
import io
import json
import os
from dataclasses import dataclass
from pathlib import Path

from malscope.cli import main

_ENV_PREFIXES = ("MALSCOPE_", "ANTHROPIC_")


@dataclass
class Result:
    """Exit code and captured streams of one in-process CLI run."""

    returncode: int
    stdout: str
    stderr: str


def run(*args: str, cwd: Path, env: dict[str, str] | None = None) -> Result:
    """Run ``malscope.cli.main`` in-process with a clean MALSCOPE_/ANTHROPIC_ environment."""
    out, err = io.StringIO(), io.StringIO()
    saved = {k: os.environ.pop(k) for k in list(os.environ) if k.startswith(_ENV_PREFIXES)}
    old_cwd = Path.cwd()
    os.environ["NO_COLOR"] = "1"
    os.environ.update(env or {})
    try:
        os.chdir(cwd)
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(list(args))
    finally:
        os.chdir(old_cwd)
        for k in list(os.environ):
            if k.startswith(_ENV_PREFIXES):
                del os.environ[k]
        os.environ.update(saved)
    return Result(code, out.getvalue(), err.getvalue())


def scan_json(tmp_path: Path, path: Path, *extra: str) -> tuple[dict, Result]:
    """Scan ``path`` with ``--no-ai`` and return the parsed JSON report."""
    out = tmp_path / f"{path.name}.report.json"
    res = run("scan", str(path), "--no-ai", "--no-color", "--json", str(out), *extra, cwd=tmp_path)
    assert out.exists(), res.stderr
    return json.loads(out.read_text()), res


def counted(report: dict) -> set[str]:
    """Check ids of counted (not suppressed) findings."""
    return {f["check_id"] for f in report["findings"] if not f.get("suppressed_by")}


def fast_config(tmp_path: Path, **limits: int) -> Path:
    """Write a TOML config with reduced limits (keeps DoS tests short)."""
    body = "[limits]\n" + "".join(f"{k} = {v}\n" for k, v in limits.items())
    path = tmp_path / "fast.toml"
    path.write_text(body)
    return path
