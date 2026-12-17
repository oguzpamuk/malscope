#!/usr/bin/env python3
"""seclint: AST-based banned-API scanner (04_SECURITY 3.2, 05_ARCHITECTURE 19.2, AC-24).

Usage::

    python tools/seclint.py            # scans src/ ; exit 1 if anything is found
    python tools/seclint.py PATH ...   # scans the given files/directories
    python tools/seclint.py --list-rules

A finding on a line that carries ``# SEC-ALLOW: <reason>`` (security-reviewed
exception, listed in docs/security/allowlist.md) is ignored. Some rules have a
built-in path allowlist (e.g. ``socket`` in ``worker/netguard.py``).

The tool only parses source code (``ast.parse``); it never imports or runs it.
"""

from __future__ import annotations

import argparse
import ast
import sys
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

RULES: dict[str, str] = {
    "SL001": "eval/exec/compile/__import__ are banned (SEC-30)",
    "SL002": "banned module import (pickle/marshal/subprocess/yaml/ctypes/... SEC-30/34)",
    "SL003": "banned call (os.system/popen/exec*/spawn*/fork, tempfile.mktemp, ...)",
    "SL004": "archive extraction to disk (extractall/extract/zipfile.Path, SEC-41/42)",
    "SL005": "unbounded *.decompress outside safety/bounded_io (SEC-11)",
    "SL006": "yaml.load/unsafe_load/full_load (S506)",
    "SL007": "signal.alarm timeouts are banned (SEC-03)",
    "SL008": "ast.literal_eval is banned on sample data (SEC-33)",
    "SL009": "dynamic import outside core/registry.py (SEC-31)",
    "SL010": "pickle-based IPC: Connection.send/recv, multiprocessing Queue/Pool (SEC-04)",
    "SL011": "network module outside scoring/providers (SEC-65)",
    "SL012": "re.compile in sample-touching packages; use safety.regexes (SEC-16)",
    "SL013": "log call with f-string/%/format message (SEC-52)",
    "SL014": "print() outside reporting/ and cli/ (SEC-51)",
    "SL015": "os.chmod with an executable bit (SEC-23)",
    "SL016": "open() for writing in sample-touching packages (SEC-21)",
    "SL017": "verify=False (S501)",
    "SL018": "yara.load() / yara.compile(includes=True) (SEC-82)",
    "SL019": "ZipFile.read() (unbounded decompression; use bounded_io) (SEC-11)",
}

BANNED_MODULES = {
    "pickle",
    "cPickle",
    "_pickle",
    "marshal",
    "shelve",
    "dill",
    "cloudpickle",
    "jsonpickle",
    "subprocess",
    "pty",
    "webbrowser",
    "runpy",
    "zipimport",
    "py_compile",
    "compileall",
    "ctypes",
    "cffi",
    "yaml",
    "commands",
    "imp",
}
NETWORK_MODULES = {
    "socket",
    "requests",
    "httpx",
    "aiohttp",
    "ftplib",
    "smtplib",
    "urllib.request",
    "http.client",
    "dns.resolver",
    "telnetlib",
}
BANNED_CALLS = {
    ("os", "system"),
    ("os", "popen"),
    ("os", "startfile"),
    ("os", "fork"),
    ("os", "forkpty"),
    ("tempfile", "mktemp"),
    ("shutil", "unpack_archive"),
    ("asyncio", "create_subprocess_exec"),
    ("asyncio", "create_subprocess_shell"),
}
BANNED_CALL_PREFIXES = {("os", "exec"), ("os", "spawn"), ("os", "posix_spawn")}
DECOMPRESS = {
    ("zlib", "decompress"),
    ("gzip", "decompress"),
    ("bz2", "decompress"),
    ("lzma", "decompress"),
}
LOG_METHODS = {"debug", "info", "warning", "warn", "error", "exception", "critical", "log"}
SAMPLE_PACKAGES = ("checks/", "correlation/", "analyzers/", "extractors/")
#: Rules reported as warnings unless ``--strict`` (migration period, leader decision).
WARN_RULES = frozenset({"SL012"})


@dataclass(frozen=True)
class Finding:
    path: str
    line: int
    rule: str
    detail: str

    def __str__(self) -> str:
        return f"{self.path}:{self.line}: {self.rule} {RULES[self.rule]} [{self.detail}]"


def _dotted(node: ast.AST) -> str | None:
    parts: list[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return ".".join(reversed(parts))
    return None


def _rel(path: Path) -> str:
    try:
        return path.resolve().relative_to(ROOT).as_posix()
    except ValueError:
        return path.as_posix()


class _Visitor(ast.NodeVisitor):
    def __init__(self, rel: str) -> None:
        self.rel = rel
        self.pkg_rel = rel.split("src/malscope/", 1)[-1]
        self.found: list[Finding] = []

    # helpers -------------------------------------------------------------
    def _add(self, node: ast.AST, rule: str, detail: str) -> None:
        self.found.append(Finding(self.rel, getattr(node, "lineno", 0), rule, detail))

    def _in(self, *prefixes: str) -> bool:
        return self.pkg_rel.startswith(prefixes)

    def _network_allowed(self, module: str) -> bool:
        if self._in("scoring/providers/"):
            return True
        return module == "socket" and self.pkg_rel == "worker/netguard.py"

    def _check_module(self, node: ast.AST, module: str) -> None:
        top = module.split(".")[0]
        if module in BANNED_MODULES or top in BANNED_MODULES:
            self._add(node, "SL002", module)
        for net in NETWORK_MODULES:
            if (module == net or module.startswith(net + ".")) and not self._network_allowed(net):
                self._add(node, "SL011", module)
        if module in ("multiprocessing.queues", "multiprocessing.pool"):
            self._add(node, "SL010", module)

    # imports -------------------------------------------------------------
    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            self._check_module(node, alias.name)
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        module = node.module or ""
        self._check_module(node, module)
        for alias in node.names:
            full = f"{module}.{alias.name}"
            if full in NETWORK_MODULES and not self._network_allowed(full):
                self._add(node, "SL011", full)
            if module == "multiprocessing" and alias.name in (
                "Queue",
                "SimpleQueue",
                "Pool",
                "JoinableQueue",
            ):
                self._add(node, "SL010", full)
            if module == "importlib" and alias.name == "import_module" and not self._registry():
                self._add(node, "SL009", full)
            if (module, alias.name) in DECOMPRESS and self.pkg_rel != "safety/bounded_io.py":
                self._add(node, "SL005", full)
            if module == "zipfile" and alias.name == "Path":
                self._add(node, "SL004", full)
        self.generic_visit(node)

    def _registry(self) -> bool:
        return self.pkg_rel == "core/registry.py"

    # calls ---------------------------------------------------------------
    def visit_Call(self, node: ast.Call) -> None:  # noqa: C901 - flat rule table
        name = _dotted(node.func) or ""
        parts = name.split(".")
        attr = node.func.attr if isinstance(node.func, ast.Attribute) else name
        if name in ("eval", "exec", "compile", "__import__", "builtins.eval", "builtins.exec"):
            self._add(node, "SL001", name)
        if len(parts) >= 2:
            pair = (parts[-2], parts[-1])
            if pair in BANNED_CALLS or any(
                pair[0] == m and pair[1].startswith(p) for m, p in BANNED_CALL_PREFIXES
            ):
                self._add(node, "SL003", name)
            if pair in DECOMPRESS and self.pkg_rel != "safety/bounded_io.py":
                self._add(node, "SL005", name)
            if pair in (("yaml", "load"), ("yaml", "unsafe_load"), ("yaml", "full_load")):
                self._add(node, "SL006", name)
            if pair == ("signal", "alarm"):
                self._add(node, "SL007", name)
            if pair == ("ast", "literal_eval"):
                self._add(node, "SL008", name)
            if pair == ("importlib", "import_module") and not self._registry():
                self._add(node, "SL009", name)
            if pair in (("util", "spec_from_file_location"), ("machinery", "SourceFileLoader")):
                self._add(node, "SL009", name)
            if pair == ("zipfile", "Path"):
                self._add(node, "SL004", name)
            if pair == ("re", "compile") and self._in(*SAMPLE_PACKAGES):
                self._add(node, "SL012", name)
            if pair == ("os", "chmod") and self._exec_bit(node):
                self._add(node, "SL015", name)
            if pair == ("yara", "load") or (
                pair == ("yara", "compile") and self._kw_true(node, "includes")
            ):
                self._add(node, "SL018", name)
        if attr in ("extractall", "unpack_archive"):
            self._add(node, "SL004", name or attr)
        if attr == "extract" and self._receiver_hint(node, ("zip", "tar", "archive", "zf", "tf")):
            self._add(node, "SL004", name)
        if attr == "read" and self._receiver_hint(node, ("zip", "zf")):
            self._add(node, "SL019", name)
        if attr in ("send", "recv") and self._receiver_hint(node, ("conn", "pipe")):
            self._add(node, "SL010", name)
        if attr in ("Queue", "SimpleQueue", "JoinableQueue", "Pool") and self._receiver_hint(
            node, ("mp", "multiprocessing", "ctx")
        ):
            self._add(node, "SL010", name)
        if attr in LOG_METHODS and self._receiver_hint(node, ("log", "logger", "logging")):
            self._check_log(node, name)
        if name == "print" and not self._in("reporting/", "cli/"):
            self._add(node, "SL014", name)
        if name == "open" and self._in(*SAMPLE_PACKAGES) and self._write_mode(node):
            self._add(node, "SL016", name)
        if self._kw_false(node, "verify"):
            self._add(node, "SL017", name)
        self.generic_visit(node)

    @staticmethod
    def _receiver_hint(node: ast.Call, hints: tuple[str, ...]) -> bool:
        if not isinstance(node.func, ast.Attribute):
            return False
        receiver = (_dotted(node.func.value) or "").lower().split(".")[-1]
        return any(h in receiver for h in hints)

    def _check_log(self, node: ast.Call, name: str) -> None:
        args = node.args[1:] if node.func.attr == "log" else node.args  # type: ignore[attr-defined]
        if not args:
            return
        msg = args[0]
        bad = (
            isinstance(msg, ast.JoinedStr)
            or (isinstance(msg, ast.BinOp) and isinstance(msg.op, ast.Mod))
            or (
                isinstance(msg, ast.Call)
                and isinstance(msg.func, ast.Attribute)
                and msg.func.attr == "format"
            )
        )
        if bad:
            self._add(node, "SL013", name)

    @staticmethod
    def _kw_true(node: ast.Call, key: str) -> bool:
        return any(
            k.arg == key and isinstance(k.value, ast.Constant) and k.value.value is True
            for k in node.keywords
        )

    @staticmethod
    def _kw_false(node: ast.Call, key: str) -> bool:
        return any(
            k.arg == key and isinstance(k.value, ast.Constant) and k.value.value is False
            for k in node.keywords
        )

    @staticmethod
    def _exec_bit(node: ast.Call) -> bool:
        if len(node.args) < 2:
            return False
        mode = node.args[1]
        if isinstance(mode, ast.Constant) and isinstance(mode.value, int):
            return bool(mode.value & 0o111)
        return any(
            isinstance(n, ast.Attribute) and n.attr.startswith("S_IX") for n in ast.walk(mode)
        )

    @staticmethod
    def _write_mode(node: ast.Call) -> bool:
        mode: ast.AST | None = node.args[1] if len(node.args) > 1 else None
        for k in node.keywords:
            if k.arg == "mode":
                mode = k.value
        return (
            isinstance(mode, ast.Constant)
            and isinstance(mode.value, str)
            and any(c in mode.value for c in "wax+")
        )


def scan_file(path: Path) -> list[Finding]:
    """Return findings of one Python file (allow-listed lines removed)."""
    text = path.read_text(encoding="utf-8")
    rel = _rel(path)
    try:
        tree = ast.parse(text, filename=rel)
    except SyntaxError as exc:
        return [Finding(rel, exc.lineno or 0, "SL001", f"syntax error: {exc.msg}")]
    visitor = _Visitor(rel)
    visitor.visit(tree)
    lines = text.splitlines()
    return [
        f
        for f in visitor.found
        if not (0 < f.line <= len(lines) and "SEC-ALLOW" in lines[f.line - 1])
    ]


def iter_files(paths: list[Path]) -> Iterator[Path]:
    for path in paths:
        if path.is_dir():
            yield from sorted(p for p in path.rglob("*.py") if "__pycache__" not in p.parts)
        elif path.suffix == ".py":
            yield path


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("paths", nargs="*", type=Path, default=[ROOT / "src"])
    parser.add_argument("--list-rules", action="store_true")
    parser.add_argument("--strict", action="store_true", help="treat warning rules as errors")
    args = parser.parse_args(argv)
    if args.list_rules:
        for rule, text in RULES.items():
            print(f"{rule}  {text}")
        return 0
    findings = [f for p in iter_files(args.paths) for f in scan_file(p)]
    errors = [f for f in findings if args.strict or f.rule not in WARN_RULES]
    warnings = [f for f in findings if f not in errors]
    for f in errors:
        print(f"ERROR {f}")
    for f in warnings:
        print(f"WARN  {f}")
    print(f"seclint: {len(errors)} error(s), {len(warnings)} warning(s)", file=sys.stderr)
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
