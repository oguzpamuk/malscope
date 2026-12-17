"""Registry <-> catalog (docs/design/02_CHECK_CATALOG.md) consistency for WP-3 families."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from malscope.core.check import CheckSpec
from malscope.core.enums import Priority
from malscope.core.registry import CheckRegistry, discover_checks

CATALOG = Path(__file__).resolve().parents[3] / "docs/design/02_CHECK_CATALOG.md"
FAMILIES = ("GEN", "STR", "PE", "NET", "ELF")
#: Documented deviations: (check, field) -> value taken from elsewhere in the catalog.
#: GEN-009 dedup: section 9.3 table (embedded_pe group); PE-040 rule: its logic text;
#: GEN-020 / ELF-006 rule refs are hit-dependent in the catalog, the spec keeps the base.
DEVIATIONS = {
    ("GEN-009", "dedup"): "embedded_pe",
    ("ELF-006", "dedup"): "botnet",
    ("PE-040", "rule_ref"): "11.3/signature/valid_unknown",
    ("GEN-020", "rule_ref"): "11.3/capability/yara_hunting",
    ("ELF-006", "rule_ref"): None,
}
EXPECTED_MVP = {"GEN": 22, "STR": 26, "PE": 34, "NET": 7, "ELF": 7}


def _catalog() -> dict[str, dict[str, object]]:
    text = CATALOG.read_text(encoding="utf-8")
    entries: dict[str, dict[str, object]] = {}
    blocks = re.split(r"\n#### ", text)
    for block in blocks[1:]:
        m = re.match(r"((?:GEN|STR|PE|NET|ELF)-\d{3}) ", block)
        if not m:
            continue
        meta = block.split("\n", 2)[1]

        def get(key: str, meta: str = meta) -> str:
            found = re.search(rf"`{key}:` (.+?)(?: · `|$)", meta)
            return found.group(1) if found else ""

        kat = get("Cat\\.")
        entries[m.group(1)] = {
            "severity": get("Sev\\.").split()[0],
            "category": kat.split()[0],
            "rule_ref": (re.search(r"`(11\.3/[\w/]+|meta/[\w_]+)`", kat) or [None, None])[1],
            "dedup": (re.search(r"dedup_key: (\w+)", kat) or [None, None])[1],
            "attack": tuple(re.findall(r"T\d{4}(?:\.\d{3})?", get("ATT&CK"))),
            "priority": get("Priority").strip(),
            "kl": get("CL").strip(),
            "suppresses": tuple(
                re.findall(
                    r"[A-Z]{2,4}-\d{3}",
                    (re.search("\\*\\*Suppresses:\\*\\*(.+)", block) or [None, ""])[1],
                )
            ),
        }
    return entries


@pytest.fixture(scope="module")
def specs() -> dict[str, CheckSpec]:
    reg = CheckRegistry()
    from malscope.core import registry as r

    discover_checks()
    for item in r.DEFAULT_REGISTRY.all(include_next=True):
        if item.spec.family in FAMILIES:
            reg.register(item)
    return {c.spec.id: c.spec for c in reg.all(include_next=True)}


def test_counts_per_family(specs: dict[str, CheckSpec]) -> None:
    for fam, n in EXPECTED_MVP.items():
        assert sum(1 for s in specs.values() if s.family == fam and s.priority is Priority.MVP) == n


def test_registry_matches_catalog(specs: dict[str, CheckSpec]) -> None:
    catalog = _catalog()
    mvp = {k for k, v in catalog.items() if v["priority"] == "MVP"}
    assert mvp == set(specs), sorted(mvp ^ set(specs))
    for cid, spec in specs.items():
        row = catalog[cid]
        if cid != "GEN-020":  # rule-dependent severity, base medium
            assert spec.default_severity.value == row["severity"], cid
        assert spec.score_category.value == row["category"], cid
        assert spec.attack == row["attack"], cid
        assert spec.checklist_ref == row["kl"], cid
        assert spec.dedup_key == DEVIATIONS.get((cid, "dedup"), row["dedup"]), cid
        assert spec.rule_ref == DEVIATIONS.get((cid, "rule_ref"), row["rule_ref"]), cid
        assert set(row["suppresses"]) <= set(spec.suppresses), cid


def test_no_pefile_or_dnfile_requirement(specs: dict[str, CheckSpec]) -> None:
    for spec in specs.values():
        assert not {"pefile", "dnfile", "pyelftools"} & set(spec.requires), spec.id
    assert specs["GEN-020"].requires == ("yara-python",)
