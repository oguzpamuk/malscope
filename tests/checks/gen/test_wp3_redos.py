"""ReDoS guard (SEC-16 / ST-30): every WP-3 pattern on long adversarial input stays fast."""

from __future__ import annotations

import time

import pytest

import malscope.checks.elf._patterns
import malscope.checks.gen._patterns
import malscope.checks.pe._patterns
import malscope.checks.pe.pe_032_manifest_elevation
import malscope.checks.pe.pe_034_runtime_wrapper
import malscope.checks.str._patterns  # noqa: F401
from malscope.checks.gen._regex import REGISTRY

N = 200_000
#: 200k characters; the slowest pattern needs ~0.06 s (CR-03: was 1.0 s and flaky).
BUDGET_S = 1.0
ADVERSARIAL = [
    "a" * N,
    "A" * N,
    "1" * N,
    "1," * (N // 2),
    "\\" * N,
    " " * N,
    "a." * (N // 2),
    "powershell " * (N // 11),
    "http://" + "a" * N,
    "\\\\" + "a." * (N // 2),
    "rundll32 " + "x" * N,
    "TVq" * (N // 3),
    "/dev/tcp/" + "a" * N,
    "A" * 2047 + "!" + "A" * 2047 + "!",
]


@pytest.mark.security
@pytest.mark.parametrize("pid", sorted(REGISTRY))
def test_pattern_linear_on_adversarial_input(pid: str) -> None:
    pat = REGISTRY[pid]
    for sample in ADVERSARIAL:
        elapsed = _measure(pat, sample)
        if elapsed >= BUDGET_S:  # CR-03: one retry, a busy machine must not fail the gate
            elapsed = min(elapsed, _measure(pat, sample))
        assert elapsed < BUDGET_S, f"{pid} took {elapsed:.2f}s on {sample[:20]!r}"


def _measure(pat, sample: str) -> float:
    start = time.perf_counter()
    for _ in pat.finditer(sample, limit=1000):
        pass
    return time.perf_counter() - start


def test_registry_ids_unique_and_bounded() -> None:
    assert len(REGISTRY) >= 150
    for pid, pat in REGISTRY.items():
        assert pat.max_len > 0, pid
        assert ".*" not in pat.regex.pattern.replace("\\.*", ""), pid
