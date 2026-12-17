"""JSON Schema generation for ``malscope.report/1`` (05_ARCHITECTURE §14.3, FR-38).

The schema is derived from the frozen dataclasses in ``core.models`` so that
it cannot drift; ``docs/schema/report.schema.json`` is the committed snapshot
(regenerate with ``python -m malscope.reporting.schema docs/schema``) and a
unit test compares both. ``tools/gen_schema.py`` (WP-1) may call
:func:`report_json_schema` too.
"""

from __future__ import annotations

import dataclasses
import json
import sys
import types
import typing
from enum import Enum
from pathlib import Path
from typing import Any, Union, get_args, get_origin

from malscope.core.models import REPORT_SCHEMA_VERSION, Report

__all__ = ["dataclass_schema", "report_json_schema", "write_schemas"]


def _type_schema(tp: Any, defs: dict[str, Any]) -> dict[str, Any]:
    origin = get_origin(tp)
    if tp is Any:
        return {}
    if origin in (Union, types.UnionType):
        args = tuple(a for a in get_args(tp) if a is not type(None))
        inner = [_type_schema(a, defs) for a in args]
        has_none = len(args) != len(get_args(tp))
        variants = [*inner, {"type": "null"}] if has_none else inner
        return variants[0] if len(variants) == 1 else {"anyOf": variants}
    if origin is tuple:
        args = get_args(tp)
        return {"type": "array", "items": _type_schema(args[0], defs) if args else {}}
    if origin is dict:
        _, val = get_args(tp)
        return {"type": "object", "additionalProperties": _type_schema(val, defs)}
    if isinstance(tp, type) and issubclass(tp, Enum):
        return {"type": "string", "enum": [m.value for m in tp]}
    if isinstance(tp, type) and dataclasses.is_dataclass(tp):
        name = tp.__name__
        if name not in defs:
            defs[name] = {}
            defs[name] = dataclass_schema(tp, defs)
        return {"$ref": f"#/$defs/{name}"}
    simple = {str: "string", int: "integer", float: "number", bool: "boolean"}
    if tp in simple:
        return {"type": simple[tp]}
    if tp is type(None):
        return {"type": "null"}
    raise TypeError(f"unsupported type {tp!r}")


def dataclass_schema(cls: type, defs: dict[str, Any]) -> dict[str, Any]:
    """Return the object schema of dataclass ``cls`` (strict: no additional properties)."""
    hints = typing.get_type_hints(cls)
    props: dict[str, Any] = {}
    required: list[str] = []
    for f in dataclasses.fields(cls):
        if f.name.startswith("_"):
            continue
        props[f.name] = _type_schema(hints[f.name], defs)
        if f.default is dataclasses.MISSING and f.default_factory is dataclasses.MISSING:
            required.append(f.name)
    return {
        "type": "object",
        "additionalProperties": False,
        "required": required,
        "properties": props,
    }


def report_json_schema() -> dict[str, Any]:
    """Return the JSON Schema (draft 2020-12) of the JSON report."""
    defs: dict[str, Any] = {}
    root = dataclass_schema(Report, defs)
    root["properties"]["schema_version"] = {"const": REPORT_SCHEMA_VERSION}
    return {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": "https://malscope.invalid/schema/report-1.json",
        "title": REPORT_SCHEMA_VERSION,
        **root,
        "$defs": dict(sorted(defs.items())),
    }


def _dump(obj: Any) -> str:
    return json.dumps(obj, ensure_ascii=True, sort_keys=True, indent=2) + "\n"


def write_schemas(out_dir: Path) -> tuple[Path, Path]:
    """Write ``report.schema.json`` and ``finding_summary.schema.json`` into ``out_dir``."""
    from malscope.scoring.summary import FINDING_SUMMARY_SCHEMA

    out_dir.mkdir(parents=True, exist_ok=True)
    report = out_dir / "report.schema.json"
    summary = out_dir / "finding_summary.schema.json"
    report.write_text(_dump(report_json_schema()), encoding="utf-8")
    summary.write_text(_dump(FINDING_SUMMARY_SCHEMA), encoding="utf-8")
    return report, summary


if __name__ == "__main__":  # pragma: no cover - maintenance entry point
    write_schemas(Path(sys.argv[1] if len(sys.argv) > 1 else "docs/schema"))
