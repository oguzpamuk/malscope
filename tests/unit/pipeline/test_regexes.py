"""PatternRegistry (SEC-16, ST-30)."""

from __future__ import annotations

import re

import pytest

from malscope.core.errors import RegistryError
from malscope.safety.limits import Budget, Limits
from malscope.safety.regexes import PATTERNS, PatternDefinitionError, PatternRegistry


def reg():
    return PatternRegistry(window_chars=10_000)


def test_register_and_search_windows_without_duplicates():
    r = reg()
    r.register("URL_01", r"https?://[a-z0-9./]{1,100}", prefilter=("http",))
    text = "x" * 9_950 + "http://a.invalid/zz " + "y" * 30_000 + "HTTP://b.invalid "
    hits = list(r.search_text("URL_01", text, Budget(Limits())))
    assert [h[1] for h in hits] == ["http://a.invalid/zz", "HTTP://b.invalid"]
    assert hits[0][0] == 9_950


def test_rejects_unbounded_and_invalid():
    r = reg()
    for bad in (r"a+", r".*x", r"(a{1,10}){1,1000}"):
        with pytest.raises(PatternDefinitionError):
            r.register("BAD_01", bad)
    with pytest.raises(PatternDefinitionError):
        r.register("bad id", "a")
    with pytest.raises(PatternDefinitionError):
        r.register("BAD_02", "(")
    r.register("OK_01", "a{1,5}", max_len=5)
    with pytest.raises(RegistryError):
        r.register("OK_01", "b")
    with pytest.raises(PatternDefinitionError):
        r.register("OK_02", "a{1,5}", max_match=2)


def test_lines_first_keywords_case_sensitivity():
    r = reg()
    r.register("CS_01", "Abc", flags=0)
    r.register_keywords("LOLBINS", ["CMD", "mshta"])
    assert list(
        r.search_lines("CS_01", "abc\nxAbc\n" + "Abc" * 10, Budget(Limits()), max_results=2)
    ) == [(5, "Abc"), (9, "Abc")]
    assert r.first("CS_01", "zzAbc") == (2, "Abc")
    assert r.first("CS_01", "abc") is None
    assert r.keywords("LOLBINS") == frozenset({"cmd", "mshta"})
    with pytest.raises(RegistryError):
        r.keywords("NOPE")
    with pytest.raises(RegistryError):
        r.get("NOPE")
    assert r.ids() == ("CS_01",) and "CS_01" in r and len(r) == 1


def test_max_results_and_input_cap():
    r = PatternRegistry(window_chars=10_000, max_input_chars=100)
    r.register("A_01", "a")
    assert len(list(r.search_text("A_01", "a" * 1000, Budget(Limits())))) == 100
    assert len(list(r.search_text("A_01", "a" * 50, Budget(Limits()), max_results=3))) == 3


def test_budget_checked_per_window():
    r = reg()
    r.register("A_02", "a")
    now = [0.0]
    budget = Budget(Limits(root_timeout_s=1), clock=lambda: now[0])
    now[0] = 2
    from malscope.core.errors import BudgetExceeded

    with pytest.raises(BudgetExceeded):
        list(r.search_text("A_02", "aaa", budget))


def test_st30_probe_bounded_pattern_is_fast():
    r = PatternRegistry()
    r.register(
        "DOM_01", r"[a-z0-9-]{1,63}(?:\.[a-z0-9-]{1,63}){1,4}\.(?:com|net)", prefilter=(".",)
    )
    assert r.probe("DOM_01", size=200_000) < 2.0


@pytest.mark.security
def test_st30_every_registered_pattern_in_process():
    """ST-30 for every pattern registered so far in this process (WP-3/4 patterns included)."""
    slow = {pid: t for pid in PATTERNS.ids() if (t := PATTERNS.probe(pid, size=100_000)) > 0.5}
    assert not slow, slow


def test_flags_default_ignorecase():
    r = reg()
    spec = r.register("IC_01", "abc")
    assert spec.ignore_case and spec.regex.flags & re.IGNORECASE
