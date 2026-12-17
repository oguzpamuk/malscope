#!/usr/bin/env python3
"""catalog_sync: registered checks <-> docs/design/02_CHECK_CATALOG.md consistency.

Usage::

    python tools/catalog_sync.py                 # text report, exit 1 on any difference
    python tools/catalog_sync.py --allow-missing # missing (not yet implemented) is OK
    python tools/catalog_sync.py --json

Compares the catalog's ``#### FAM-NNN — title`` entries (``Priority:`` MVP/NEXT,
``Sev.:`` base severity, ``CL:`` references) with the checks registered by the
built-in artifact (``malscope.checks``) and correlation (``malscope.correlation``)
packages. Reports: missing (catalog MVP, not registered), extra (registered, not
in catalog), priority/severity/CL mismatches and import failures.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from malscope.core.registry import (  # noqa: E402
    CHECK_PACKAGES,
    CORRELATION_PACKAGES,
    DEFAULT_REGISTRY,
    discover_modules,
)

CATALOG = ROOT / "docs" / "design" / "02_CHECK_CATALOG.md"
HEADING_RE = re.compile(r"^#### ([A-Z]{2,4}-\d{3}) — (.+)$")
PRIORITY_RE = re.compile(r"`Priority:`\s*(MVP|NEXT)")
SEVERITY_RE = re.compile(r"`Sev\.:`\s*(info|low|medium|high|critical)\b")
KL_RE = re.compile(r"`CL:`\s*([^·\n]+)")


@dataclass
class CatalogEntry:
    id: str
    title: str
    priority: str
    severity: str | None
    kl: frozenset[str]


@dataclass
class SyncReport:
    catalog_mvp: int = 0
    registered_mvp: int = 0
    missing: list[str] = field(default_factory=list)
    extra: list[str] = field(default_factory=list)
    priority_mismatch: list[str] = field(default_factory=list)
    severity_mismatch: list[str] = field(default_factory=list)
    kl_mismatch: list[str] = field(default_factory=list)
    import_errors: list[str] = field(default_factory=list)

    def failed(self, allow_missing: bool) -> bool:
        return bool(
            (self.missing and not allow_missing)
            or self.extra
            or self.priority_mismatch
            or self.severity_mismatch
            or self.import_errors
        )


def _kl_set(text: str) -> frozenset[str]:
    text = re.sub(r"\([^)]*\)", "", text)  # catalog notes such as "4.5 (PowerShell)"
    return frozenset(p.strip().strip("`") for p in re.split(r"[,;]", text) if p.strip())


def parse_catalog(text: str) -> dict[str, CatalogEntry]:
    entries: dict[str, CatalogEntry] = {}
    lines = text.splitlines()
    for i, line in enumerate(lines):
        m = HEADING_RE.match(line)
        if not m:
            continue
        meta = lines[i + 1] if i + 1 < len(lines) else ""
        prio = PRIORITY_RE.search(meta)
        sev = SEVERITY_RE.search(meta)
        kl = KL_RE.search(meta)
        entries[m.group(1)] = CatalogEntry(
            id=m.group(1),
            title=m.group(2).strip(),
            priority=(prio.group(1).lower() if prio else "unknown"),
            severity=sev.group(1) if sev else None,
            kl=_kl_set(kl.group(1)) if kl else frozenset(),
        )
    return entries


def sync(catalog: dict[str, CatalogEntry], packages: tuple[str, ...]) -> SyncReport:
    report = SyncReport()

    def on_error(module: str, exc: Exception) -> None:
        report.import_errors.append(f"{module}: {type(exc).__name__}: {exc}")

    discover_modules(packages, optional=True, on_error=on_error)
    prefixes = tuple(p + "." for p in packages)
    registered = {
        c.spec.id: c.spec
        for c in DEFAULT_REGISTRY.all(include_next=True)
        if c.module.startswith(prefixes)
    }
    report.catalog_mvp = sum(1 for e in catalog.values() if e.priority == "mvp")
    report.registered_mvp = sum(1 for s in registered.values() if s.priority.value == "mvp")
    for cid, entry in sorted(catalog.items()):
        spec = registered.get(cid)
        if spec is None:
            if entry.priority == "mvp":
                report.missing.append(cid)
            continue
        if spec.priority.value != entry.priority:
            report.priority_mismatch.append(
                f"{cid}: code={spec.priority.value} catalog={entry.priority}"
            )
        if entry.severity and spec.default_severity.value != entry.severity:
            report.severity_mismatch.append(
                f"{cid}: code={spec.default_severity.value} catalog={entry.severity}"
            )
        if entry.kl and _kl_set(spec.checklist_ref) != entry.kl:
            report.kl_mismatch.append(
                f"{cid}: code={spec.checklist_ref!r} catalog={sorted(entry.kl)}"
            )
    report.extra = sorted(set(registered) - set(catalog))
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="registry <-> catalog consistency")
    parser.add_argument("--catalog", type=Path, default=CATALOG)
    parser.add_argument("--allow-missing", action="store_true")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    catalog = parse_catalog(args.catalog.read_text(encoding="utf-8"))
    report = sync(catalog, CHECK_PACKAGES + CORRELATION_PACKAGES)
    if args.json:
        print(json.dumps(asdict(report), indent=2, ensure_ascii=False))
    else:
        print(f"catalog MVP: {report.catalog_mvp}  registered MVP: {report.registered_mvp}")
        for name in (
            "missing",
            "extra",
            "priority_mismatch",
            "severity_mismatch",
            "kl_mismatch",
            "import_errors",
        ):
            items = getattr(report, name)
            print(f"{name}: {len(items)}")
            for item in items:
                print(f"  - {item}")
    return 1 if report.failed(args.allow_missing) else 0


if __name__ == "__main__":
    sys.exit(main())
