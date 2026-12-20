"""tools/seclint.py, tools/catalog_sync.py, tools/new_check.py."""

from __future__ import annotations

import importlib.util
import shutil
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]


def _load(name):
    spec = importlib.util.spec_from_file_location(f"tool_{name}", ROOT / "tools" / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


seclint = _load("seclint")
catalog_sync = _load("catalog_sync")
new_check = _load("new_check")

BAD = """
import pickle
import subprocess
from zipfile import Path as ZP
import socket
import zlib, os, re, logging, yaml, signal, ast, importlib
log = logging.getLogger()
eval("1")
exec("x")
os.system("x")
os.execv("a", [])
zlib.decompress(b"")
yaml.load("x")
signal.alarm(1)
ast.literal_eval("1")
importlib.import_module("x")
zf.extractall("/tmp")
zf.read("a")
conn.send(obj)
mp.Queue()
log.info(f"x {y}")
log.warning("x %s" % y)
print("x")
os.chmod(p, 0o755)
requests.get(u, verify=False)
yara.load("r")
open(p, "w")
re.compile("a")
ok = 1  # SEC-ALLOW: reviewed
eval("2")  # SEC-ALLOW: reviewed exception
"""


def test_seclint_finds_every_rule(tmp_path):
    f = tmp_path / "src" / "malscope" / "checks" / "x.py"
    f.parent.mkdir(parents=True)
    f.write_text(BAD)
    rules = {x.rule for x in seclint.scan_file(f)}
    assert rules == set(seclint.RULES)
    lines = [x.line for x in seclint.scan_file(f)]
    assert BAD.splitlines().index('eval("2")  # SEC-ALLOW: reviewed exception') + 1 not in lines


def test_seclint_allowlists_and_exit_codes(tmp_path):
    ok = tmp_path / "src" / "malscope" / "worker" / "netguard.py"
    ok.parent.mkdir(parents=True)
    ok.write_text("import socket\n")
    assert seclint.scan_file(ok) == []
    assert seclint.main([str(ok)]) == 0
    bad = tmp_path / "bad.py"
    bad.write_text("import pickle\n")
    assert seclint.main([str(bad)]) == 1
    warn = tmp_path / "src" / "malscope" / "checks" / "w.py"
    warn.parent.mkdir(parents=True)
    warn.write_text("import re\nX = re.compile('a')\n")
    assert seclint.main([str(warn)]) == 0 and seclint.main(["--strict", str(warn)]) == 1


def test_seclint_wp1_code_is_clean():
    paths = [
        ROOT / "src/malscope" / p
        for p in (
            "pipeline",
            "worker",
            "config",
            "logs.py",
            "safety/regexes.py",
            "core/registry.py",
        )
    ]
    assert seclint.main(["--strict", *map(str, paths)]) == 0


def test_catalog_parse_and_sync_real_catalog():
    catalog = catalog_sync.parse_catalog(catalog_sync.CATALOG.read_text(encoding="utf-8"))
    mvp = [e for e in catalog.values() if e.priority == "mvp"]
    assert len(mvp) == 196 and len(catalog) == 238  # + CMB-011 (S6)
    assert catalog["PE-005"].severity == "medium" and "4.1" in catalog["PE-005"].kl
    assert catalog_sync._kl_set("4.5 (PowerShell), 6.5 AA-9") == {"4.5", "6.5 AA-9"}
    report = catalog_sync.sync(catalog, ("malscope.checks", "malscope.correlation"))
    # Other WPs' in-progress modules may be missing or broken; the tool must report, not crash.
    assert report.catalog_mvp == 196
    assert all(isinstance(x, str) for x in report.missing + report.import_errors)
    assert report.failed(allow_missing=True) is bool(
        report.extra or report.priority_mismatch or report.severity_mismatch or report.import_errors
    )


def test_catalog_sync_detects_extra_and_mismatch():
    text = "#### PE-005 — x\n`Type:` pe · `Sev.:` high · `Priority:` MVP · `CL:` 9.9\n"
    report = catalog_sync.sync(catalog_sync.parse_catalog(text), ("malscope.checks.pe",))
    assert report.severity_mismatch and report.kl_mismatch
    assert report.failed(allow_missing=False)


def test_new_check_generates_and_refuses_overwrite(tmp_path):
    shutil.copytree(ROOT / "src", tmp_path / "src")
    args = [
        "PE-099",
        "--name",
        "demo",
        "--title",
        "Demo",
        "--applies-to",
        "pe_group",
        "--models",
        "PE",
        "--kl",
        "4.1",
        "--slug",
        "PE.DEMO.X",
        "--root",
        str(tmp_path),
    ]
    assert new_check.main(args) == 0
    module = tmp_path / "src/malscope/checks/pe/pe_099_demo.py"
    test = tmp_path / "tests/checks/pe/test_pe_099.py"
    assert module.exists() and test.exists()
    compile(module.read_text(), str(module), "exec")
    assert 'id="PE-099"' in module.read_text() and "models=(PE,)" in module.read_text()
    assert new_check.main(args) == 1
    assert new_check.main([*args, "--force"]) == 0
    assert (
        new_check.main(["CMB-099", "--name", "chain", "--title", "C", "--root", str(tmp_path)]) == 0
    )
    assert (tmp_path / "src/malscope/correlation/cmb_099_chain.py").exists()
    with pytest.raises(SystemExit):
        new_check.main(["bad", "--name", "x_y", "--title", "t", "--root", str(tmp_path)])
