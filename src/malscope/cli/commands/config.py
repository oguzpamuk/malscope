"""``malscope config show`` (PRD FR-42, AC-27; 05_ARCHITECTURE §15).

Prints the effective configuration (all layers merged: defaults < user config
< ``--config`` < ``MALSCOPE_*`` env) and, for every key, the layer that set
it. API keys are never part of the configuration (ADR-09); their environment
variables are reported only as ``set`` / ``unset`` and
their values are never read into the output.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections.abc import Iterator, Mapping, Sequence
from typing import Any, Final

from malscope.config.loader import LoadedConfig, load_config, merge_documents
from malscope.config.schema import AI_KEY_ENV, ANTHROPIC_KEY_ENV
from malscope.core.enums import ExitCode
from malscope.core.errors import ConfigError
from malscope.safety.render import for_name

__all__ = ["effective_document", "run_config", "secret_status", "value_sources"]

_SECRET_ENVS: Final = (AI_KEY_ENV, ANTHROPIC_KEY_ENV, "MALSCOPE_REDACTION_KEY")
_BARE_KEY: Final = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-")


def effective_document(loaded: LoadedConfig) -> dict[str, Any]:
    """Merge every layer of ``loaded`` (TOML document shape)."""
    merged: dict[str, Any] = {}
    for _source, layer in loaded.layers:
        merged = merge_documents(merged, layer)
    return merged


def _leaves(doc: Mapping[str, Any], prefix: tuple[str, ...] = ()) -> Iterator[tuple[str, ...]]:
    for key, value in doc.items():
        path = (*prefix, str(key))
        if isinstance(value, Mapping) and value:
            yield from _leaves(value, path)
        else:
            yield path


def _lookup(doc: Mapping[str, Any], path: Sequence[str]) -> bool:
    cur: Any = doc
    for part in path:
        if not isinstance(cur, Mapping) or part not in cur:
            return False
        cur = cur[part]
    return True


def value_sources(loaded: LoadedConfig) -> dict[str, str]:
    """Map ``section.key`` -> name of the last layer that set it."""
    out: dict[str, str] = {}
    for path in _leaves(effective_document(loaded)):
        source = "defaults"
        for name, layer in loaded.layers:
            if _lookup(layer, path):
                source = name
        out[".".join(path)] = source
    return out


def secret_status(environ: Mapping[str, str] | None = None) -> dict[str, str]:
    """``{variable: "set" | "unset"}``; the values themselves are never returned."""
    env = os.environ if environ is None else environ
    return {name: ("set" if env.get(name) else "unset") for name in _SECRET_ENVS}


def _toml_key(key: str) -> str:
    return key if key and set(key) <= _BARE_KEY else json.dumps(key, ensure_ascii=True)


def _toml_value(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return repr(value)
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=True)
    if isinstance(value, (list, tuple)):
        return "[" + ", ".join(_toml_value(v) for v in value) + "]"
    if isinstance(value, Mapping):
        return "{" + ", ".join(f"{_toml_key(k)} = {_toml_value(v)}" for k, v in value.items()) + "}"
    return json.dumps(str(value), ensure_ascii=True)


def _render_toml(
    doc: Mapping[str, Any], sources: Mapping[str, str], prefix: tuple[str, ...] = ()
) -> list[str]:
    lines: list[str] = []
    scalars = {k: v for k, v in doc.items() if not (isinstance(v, Mapping) and v)}
    tables = {k: v for k, v in doc.items() if isinstance(v, Mapping) and v}
    if prefix and (scalars or not tables):
        lines.append("")
        lines.append("[" + ".".join(_toml_key(p) for p in prefix) + "]")
    for key, value in scalars.items():
        src = sources.get(".".join((*prefix, str(key))), "defaults")
        lines.append(f"{_toml_key(str(key))} = {_toml_value(value)}  # {src}")
    for key, value in tables.items():
        lines += _render_toml(value, sources, (*prefix, str(key)))
    return lines


def _render_text(loaded: LoadedConfig) -> str:
    doc = effective_document(loaded)
    sources = value_sources(loaded)
    head = [
        "# malscope effective configuration",
        "# precedence (lowest to highest): " + " < ".join(loaded.sources),
        "# the comment at the end of each line is the source that set the value",
        "# secrets: "
        + ", ".join(f"{k}={v}" for k, v in secret_status().items())
        + " (values are never shown)",
    ]
    if loaded.offline:
        head.append("# MALSCOPE_OFFLINE active: all network access disabled")
    return "\n".join(head + _render_toml(doc, sources)) + "\n"


def _render_json(loaded: LoadedConfig) -> str:
    payload = {
        "schema": "malscope.config/1",
        "sources": list(loaded.sources),
        "config": effective_document(loaded),
        "value_sources": value_sources(loaded),
        "secrets": secret_status(),
        "offline": loaded.offline,
        "config_sha256": loaded.sha256,
    }
    return json.dumps(payload, ensure_ascii=True, indent=2, sort_keys=True) + "\n"


def run_config(args: argparse.Namespace) -> int:
    """Execute ``malscope config show``."""
    if getattr(args, "config_command", None) != "show":
        print(
            "malscope: usage: malscope config show [-c FILE] [--format toml|json]",
            file=sys.stderr,
        )
        return int(ExitCode.USAGE)
    try:
        loaded = load_config(config_file=args.config)
    except ConfigError as exc:
        print(
            f"malscope: configuration error: {for_name(exc, 400)}",
            file=sys.stderr,
        )
        return int(ExitCode.USAGE)
    for warning in loaded.warnings:
        print(f"malscope: warning: {for_name(warning, 300)}", file=sys.stderr)
    text = _render_json(loaded) if args.format == "json" else _render_text(loaded)
    sys.stdout.write(text)
    return int(ExitCode.OK)
