"""Registry <-> catalog (docs/design/02_CHECK_CATALOG.md) contract for the WP-4 families."""

from __future__ import annotations

import importlib
import pathlib
import re

import pytest

from malscope.core.enums import Priority, Severity
from malscope.core.registry import CheckRegistry, discover_checks

FAMILIES = ("OFF", "RTF", "PDF", "LNK", "SCR", "ARC", "HTM", "WIN", "CMB")
PACKAGES = [f"malscope.checks.{f.lower()}" for f in FAMILIES if f != "CMB"] + [
    "malscope.correlation"
]
CATALOG = pathlib.Path(__file__).resolve().parents[3] / "docs/design/02_CHECK_CATALOG.md"
HEAD = re.compile(r"^#### (?P<id>[A-Z]{2,4}-\d{3}) — ", re.M)


def _catalog() -> dict[str, dict[str, object]]:
    text = CATALOG.read_text(encoding="utf-8")
    heads = list(HEAD.finditer(text))
    out: dict[str, dict[str, object]] = {}
    for i, h in enumerate(heads):
        cid = h.group("id")
        if cid.split("-")[0] not in FAMILIES:
            continue
        body = text[h.end() : heads[i + 1].start() if i + 1 < len(heads) else len(text)]
        meta = body.splitlines()[1]
        sev = re.search(r"`Sev\.:` (\w+)", meta)
        dk = re.search(r"dedup_key: (\w+)", meta)
        prio = re.search(r"`Priority:` (\w+)", meta)
        sup = re.search("\\*\\*Suppresses:\\*\\* ([^\\n]+)", body)
        out[cid] = {
            "severity": sev.group(1) if sev else None,
            "dedup": dk.group(1) if dk else None,
            "mvp": prio is not None and prio.group(1) == "MVP",
            "suppresses": set(re.findall(r"[A-Z]{2,4}-\d{3}", sup.group(1))) if sup else set(),
        }
    return out


@pytest.fixture(scope="module")
def registry() -> CheckRegistry:
    from malscope.core.registry import DEFAULT_REGISTRY

    discover_checks(packages=PACKAGES)
    for p in PACKAGES:
        importlib.import_module(p)
    return DEFAULT_REGISTRY


def test_counts(registry: CheckRegistry) -> None:
    mine = [c for c in registry.all() if c.spec.family in FAMILIES]
    counts = {f: sum(c.spec.family == f for c in mine) for f in FAMILIES}
    assert counts == {
        "OFF": 18,
        "RTF": 4,
        "PDF": 11,
        "LNK": 8,
        "SCR": 23,
        "ARC": 11,
        "HTM": 9,
        "WIN": 4,
        "CMB": 11,  # CMB-011 (ANALYST_REVIEW S6)
    }
    assert len(mine) == 99


def test_matches_catalog(registry: CheckRegistry) -> None:
    cat = _catalog()
    mvp = {cid for cid, m in cat.items() if m["mvp"]}
    registered = {c.spec.id for c in registry.all(include_next=True) if c.spec.family in FAMILIES}
    assert registered == mvp
    for cid in sorted(mvp):
        spec = registry.get(cid).spec
        m = cat[cid]
        assert spec.priority is Priority.MVP
        if m["severity"] in {s.value for s in Severity}:
            assert spec.default_severity is Severity(m["severity"]), cid
        else:  # ARC-008: "highest triggered sub-rule"; registered base is medium
            assert cid == "ARC-008" and spec.default_severity is Severity.MEDIUM
        assert spec.dedup_key == m["dedup"], cid
        assert set(spec.suppresses) == m["suppresses"], cid
        # logic changes bump the minor version (ANALYST_REVIEW fixes: 1.1.0)
        assert spec.version.startswith("1.") and spec.checklist_ref and spec.recommendation
        assert "olefile" not in spec.requires and "pefile" not in spec.requires


def test_module_docstrings_name_their_check(registry: CheckRegistry) -> None:
    for c in registry.all():
        if c.spec.family not in FAMILIES:
            continue
        doc = importlib.import_module(c.module).__doc__ or ""
        assert doc.startswith(f"{c.spec.id}:"), c.module
        for word in ("Severity", "FP"):
            assert word in doc, (c.module, word)
