"""``malscope checks list|show``: registered checks with severity, family and category.

Explains *what* is counted (NFR-13): each listed id is one counted unit per
artifact (catalog K1). Metadata comes from :class:`CheckMeta`; built-in check
modules are imported through ``core.registry.discover_checks`` (no
third-party plugins unless allow-listed, SEC-81).
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence

from malscope.core.check import CheckMeta
from malscope.core.enums import ExitCode
from malscope.core.errors import MalscopeError
from malscope.core.serde import to_jsonable
from malscope.safety.render import for_terminal

__all__ = ["load_check_metadata", "run_checks"]


def load_check_metadata(*, include_next: bool = False) -> tuple[CheckMeta, ...]:
    """Discover built-in artifact and correlation checks and return their metadata (sorted)."""
    from malscope.core.registry import (
        CHECK_PACKAGES,
        CORRELATION_PACKAGES,
        DEFAULT_REGISTRY,
        discover_checks,
    )

    discover_checks(packages=(*CHECK_PACKAGES, *CORRELATION_PACKAGES))
    return tuple(
        CheckMeta.from_spec(c.spec) for c in DEFAULT_REGISTRY.all(include_next=include_next)
    )


def _filter(metas: Sequence[CheckMeta], args: argparse.Namespace) -> list[CheckMeta]:
    out = list(metas)
    if args.family:
        out = [m for m in out if m.id.split("-", 1)[0] == args.family.upper()]
    if args.type:
        out = [m for m in out if args.type.lower() in m.types]
    if args.severity:
        out = [m for m in out if m.default_severity.value == args.severity]
    return out


def _types_text(types: Sequence[str]) -> str:
    text = ",".join(types)
    return text if len(text) <= 28 else text[:27] + "…"


def _list(args: argparse.Namespace) -> int:
    metas = _filter(load_check_metadata(include_next=args.all), args)
    if args.format == "json":
        print(
            json.dumps([to_jsonable(m) for m in metas], ensure_ascii=True, sort_keys=True, indent=2)
        )
        return int(ExitCode.OK)
    print(f"{'ID':<9}{'SEVERITY':<10}{'FAM':<6}{'CATEGORY':<11}{'SCOPE':<12}{'TYPES':<30}TITLE")
    for m in metas:
        family = m.id.split("-")[0]
        types = for_terminal(_types_text(m.types), 30)
        print(
            f"{for_terminal(m.id, 9):<9}{m.default_severity.value:<10}{for_terminal(family, 5):<6}"
            f"{m.score_category.value:<11}{m.scope.value:<12}{types:<30}"
            f"{for_terminal(m.title, 120, defang_iocs=False)}"
        )
    families = sorted({m.id.split("-")[0] for m in metas})
    print(f"\nTotal {len(metas)} checks, {len(families)} families ({', '.join(families)}).")
    print("Note: each check is counted once for every artifact it applies to.")
    return int(ExitCode.OK)


def _show(args: argparse.Namespace) -> int:
    metas = load_check_metadata(include_next=True)
    key = args.check
    match = next((m for m in metas if m.id == key.upper() or m.slug == key), None)
    if match is None:
        print(f"malscope: unknown check: {for_terminal(key, 64)}", file=sys.stderr)
        return int(ExitCode.USAGE)
    if args.format == "json":
        print(json.dumps(to_jsonable(match), ensure_ascii=True, sort_keys=True, indent=2))
        return int(ExitCode.OK)
    m = match
    rows = [
        ("ID", m.id),
        ("Slug", m.slug or "-"),
        ("Title", m.title),
        ("Family", m.id.split("-")[0]),
        ("Default severity", m.default_severity.value),
        ("Score category", m.score_category.value),
        (
            "Points",
            (
                f"{m.score_points:g} (score_points)"
                if m.score_points is not None
                else (f"rule_ref {m.rule_ref}" if m.rule_ref else "default by severity")
            ),
        ),
        ("Dedup group", m.dedup_key or m.id),
        (
            "Scope / priority",
            f"{m.scope.value} / {m.priority.value}" + (" (root only)" if m.root_only else ""),
        ),
        ("Applies to types", ", ".join(m.types)),
        ("Required packages", ", ".join(m.requires) or "-"),
        ("Models", ", ".join(m.models) or "-"),
        ("ATT&CK", ", ".join(m.attack) or "-"),
        ("Suppresses", ", ".join(m.suppresses) or "-"),
        ("Checklist ref", m.checklist_ref),
        ("Version", m.version),
        ("Description", m.description),
        ("Recommendation", m.recommendation),
        ("Severity rationale", m.severity_rationale or "-"),
        ("FP note", m.fp_note or "-"),
    ]
    for label, value in rows:
        print(f"{label:<20}: {for_terminal(value, 2000, defang_iocs=False)}")
    return int(ExitCode.OK)


def run_checks(args: argparse.Namespace) -> int:
    """Dispatch ``checks list`` / ``checks show``."""
    try:
        if args.checks_command == "list":
            return _list(args)
        if args.checks_command == "show":
            return _show(args)
    except (MalscopeError, ImportError) as exc:
        print(
            f"malscope: could not load the check registry: {for_terminal(exc, 300)}",
            file=sys.stderr,
        )
        return int(ExitCode.INTERNAL)
    print("usage: malscope checks {list,show}", file=sys.stderr)
    return int(ExitCode.USAGE)
