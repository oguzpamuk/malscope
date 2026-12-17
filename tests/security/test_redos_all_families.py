"""ReDoS guard for every check family (BUG-06, CR-03, SEC-16 / ST-30).

Collects every compiled pattern exported by ``malscope.checks.<family>._patterns``
(plain ``re.Pattern`` objects, ``Pat`` wrappers and those nested in dicts or
tuples) and runs it over 1 MB adversarial inputs: long single-character runs
and short repeated units that maximise backtracking for the bounded classes
used in the catalog (``[a-z0-9-]{1,63}``, ``[^>]{0,1000}``, padding runs ...).

The whole input is searched in one call (no windowing), so a pattern only
passes if its *per-position* work is small. Budget: 1.5 s per pattern and
input on 1 MB (current worst case is about 0.3 s; the pre-fix BUG-06 patterns
took 2-5 s); a measurement above the
budget is repeated once and the faster run counts, so a busy CI machine does
not make the test flaky (CR-03).
"""

from __future__ import annotations

import importlib
import pkgutil
import re
import time
from collections.abc import Iterator

import pytest

import malscope.checks as checks_pkg
from malscope.checks.gen._regex import Pat

N = 1_000_000
BUDGET_S = 1.5
MAX_MATCHES = 2_000

ADVERSARIAL: dict[str, str] = {
    "letter": "a" * N,
    "space": " " * N,
    "dotted": "A." * (N // 2),
    "tag": "<a " * (N // 3),
}


def _collect(obj: object, name: str) -> Iterator[tuple[str, re.Pattern[str]]]:
    if isinstance(obj, Pat):
        yield name, obj.regex
    elif isinstance(obj, re.Pattern):
        if isinstance(obj.pattern, str):
            yield name, obj
    elif isinstance(obj, dict):
        for key, value in obj.items():
            yield from _collect(value, f"{name}[{key}]")
    elif isinstance(obj, (tuple, list)):
        for i, value in enumerate(obj):
            yield from _collect(value, f"{name}[{i}]")


def _family_patterns() -> dict[str, re.Pattern[str]]:
    found: dict[str, re.Pattern[str]] = {}
    for info in sorted(pkgutil.iter_modules(checks_pkg.__path__), key=lambda m: m.name):
        try:
            module = importlib.import_module(f"malscope.checks.{info.name}._patterns")
        except ModuleNotFoundError:
            continue
        for attr, value in vars(module).items():
            if attr.startswith("__"):
                continue
            for name, rx in _collect(value, f"{info.name}.{attr}"):
                found.setdefault(name, rx)
    return found


PATTERNS = _family_patterns()


def _measure(rx: re.Pattern[str], text: str) -> float:
    start = time.perf_counter()
    for count, _m in enumerate(rx.finditer(text), 1):
        if count >= MAX_MATCHES:
            break
    return time.perf_counter() - start


def test_every_family_contributes_patterns() -> None:
    families = {name.split(".", 1)[0] for name in PATTERNS}
    assert {"arc", "gen", "htm", "off", "pdf", "pe", "scr", "str", "win"} <= families
    assert len(PATTERNS) >= 400


@pytest.mark.security
@pytest.mark.slow
@pytest.mark.parametrize("name", sorted(PATTERNS))
def test_family_pattern_linear_on_1mb(name: str) -> None:
    rx = PATTERNS[name]
    slow: dict[str, float] = {}
    for label, text in ADVERSARIAL.items():
        elapsed = _measure(rx, text)
        if elapsed > BUDGET_S:
            elapsed = min(elapsed, _measure(rx, text))
        if elapsed > BUDGET_S:
            slow[label] = round(elapsed, 2)
    assert not slow, f"{name} ({rx.pattern[:80]!r}) too slow on 1 MB: {slow}"
