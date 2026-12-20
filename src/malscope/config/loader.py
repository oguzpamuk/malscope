"""TOML configuration loader: precedence chain, strict validation, secret guard.

Precedence (FR-44, lowest first)::

    config/defaults.toml  <  ~/.config/malscope/config.toml  <  --config FILE
    (or MALSCOPE_CONFIG)  <  MALSCOPE_* environment  <  CLI overrides

Rules:

* Unknown keys and wrong types raise :class:`~malscope.core.errors.ConfigError`
  (exit 2, FR-47); the message names the key path, never a value.
* Any secret-looking key in any layer raises (ADR-09, ``assert_no_secrets``).
  The AI key is read only from the environment (``config.schema.resolve_api_key``).
* Config is never auto-loaded from the scanned directory or the CWD (SEC-80).
* A group/world-writable config file produces a warning.

CLI overrides use the TOML document shape, e.g.
``{"limits": {"max_depth": 3}, "checks": {"disable": ["GEN-006"]}}``.
"""

from __future__ import annotations

import hashlib
import os
import re
import stat
import tomllib
import typing
from collections.abc import Callable, Mapping
from dataclasses import dataclass, fields
from importlib import resources
from pathlib import Path
from typing import Any, Final

from malscope.config.schema import (
    INTEL_PROVIDERS,
    TLP_LEVELS,
    AIConfig,
    IntelConfig,
    MalscopeConfig,
    RedactionConfig,
    ReportConfig,
    assert_no_secrets,
)
from malscope.core.enums import Severity
from malscope.core.errors import ConfigError
from malscope.core.ids import CHECK_ID_RE
from malscope.core.serde import dumps
from malscope.safety.limits import Limits

__all__ = [
    "CONFIG_ENV",
    "LoadedConfig",
    "build_config",
    "config_sha256",
    "default_document",
    "load_config",
    "merge_documents",
    "parse_toml",
    "user_config_path",
]

CONFIG_ENV: Final = "MALSCOPE_CONFIG"
NO_AI_ENV: Final = "MALSCOPE_NO_AI"
OFFLINE_ENV: Final = "MALSCOPE_OFFLINE"
NO_INTEL_ENV: Final = "MALSCOPE_NO_INTEL"
LOG_FORMAT_ENV: Final = "MALSCOPE_LOG_FORMAT"
MAX_CONFIG_BYTES: Final = 1024 * 1024
_TRUE: Final = frozenset({"1", "true", "yes", "on"})
_GLOB_RE: Final = re.compile(r"\A[A-Za-z0-9_.*?\[\]!-]{1,64}\Z")
_PARAM_RE: Final = re.compile(r"\A[a-z][a-z0-9_]{0,63}\Z")
_DIST_RE: Final = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
_REPORT_FORMATS: Final = frozenset({"console", "json", "md", "html"})
_AI_PROVIDERS: Final = frozenset({"anthropic", "mock"})
_POLICY_PROFILES: Final = frozenset({"prd", "strict"})
_SEVERITIES: Final = frozenset(s.value for s in Severity)


@dataclass(frozen=True, slots=True)
class LoadedConfig:
    """Result of :func:`load_config`.

    Attributes:
        config: Effective, validated configuration.
        sources: Applied sources, lowest precedence first.
        sha256: SHA256 of the canonical JSON of ``config`` (``ToolInfo.config_sha256``).
        warnings: Non-fatal problems (e.g. world-writable config file).
        offline: ``MALSCOPE_OFFLINE`` set (AI is then also disabled).
        log_format: ``text`` or ``json`` (``MALSCOPE_LOG_FORMAT``).
        layers: ``(source, document)`` of every applied layer, lowest
            precedence first (``malscope config show`` attributes each value
            to the layer that set it last). Documents never contain secrets
            (``assert_no_secrets`` ran on each).
    """

    config: MalscopeConfig
    sources: tuple[str, ...]
    sha256: str
    warnings: tuple[str, ...] = ()
    offline: bool = False
    log_format: str = "text"
    layers: tuple[tuple[str, Mapping[str, Any]], ...] = ()


# --------------------------------------------------------------------------- #
# Documents
# --------------------------------------------------------------------------- #


def parse_toml(text: str, source: str) -> dict[str, Any]:
    """Parse a TOML document and run the secret-key guard.

    Raises:
        ConfigError: Invalid TOML or a secret-like key.
    """
    try:
        doc = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"{source}: invalid TOML ({exc})") from exc
    assert_no_secrets(doc)
    return doc


def default_document() -> dict[str, Any]:
    """Return the parsed embedded ``defaults.toml``."""
    text = resources.files("malscope.config").joinpath("defaults.toml").read_text("utf-8")
    return parse_toml(text, "defaults.toml")


def merge_documents(base: Mapping[str, Any], override: Mapping[str, Any]) -> dict[str, Any]:
    """Deep-merge tables; scalars and arrays in ``override`` replace those in ``base``."""
    out: dict[str, Any] = dict(base)
    for key, value in override.items():
        current = out.get(key)
        if isinstance(value, Mapping) and isinstance(current, Mapping):
            out[key] = merge_documents(current, value)
        else:
            out[key] = value
    return out


def user_config_path(environ: Mapping[str, str] | None = None) -> Path | None:
    """Return ``$XDG_CONFIG_HOME/malscope/config.toml`` or ``~/.config/...`` (may not exist)."""
    env = os.environ if environ is None else environ
    base = env.get("XDG_CONFIG_HOME")
    if base:
        return Path(base) / "malscope" / "config.toml"
    try:
        return Path.home() / ".config" / "malscope" / "config.toml"
    except RuntimeError:
        return None


def _read_file(path: Path, warnings: list[str]) -> str:
    try:
        st = path.stat()
        with path.open("rb") as fh:
            raw = fh.read(MAX_CONFIG_BYTES + 1)
    except OSError as exc:
        raise ConfigError(f"cannot read config file {path}: {exc.strerror}") from exc
    if len(raw) > MAX_CONFIG_BYTES:
        raise ConfigError(f"config file {path} exceeds {MAX_CONFIG_BYTES} bytes")
    if st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        warnings.append(f"config file {path} is writable by group/others")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ConfigError(f"config file {path} is not UTF-8") from exc


# --------------------------------------------------------------------------- #
# Validation and building
# --------------------------------------------------------------------------- #


def _kind(tp: Any) -> str:
    if tp is bool:
        return "bool"
    if tp is int:
        return "int"
    if tp is float:
        return "float"
    if tp is str:
        return "str"
    if typing.get_origin(tp) is tuple:
        return "str_list"
    args = typing.get_args(tp)
    if str in args and type(None) in args:
        return "opt_str"
    raise TypeError(f"unsupported config field type {tp!r}")  # pragma: no cover


def _coerce(kind: str, value: Any, path: str) -> Any:  # noqa: C901 - flat type table
    if kind == "bool":
        if isinstance(value, bool):
            return value
    elif kind == "int":
        if isinstance(value, int) and not isinstance(value, bool):
            return value
    elif kind == "float":
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            return float(value)
    elif kind == "str":
        if isinstance(value, str):
            return value
    elif kind == "opt_str":
        if isinstance(value, str):
            return value or None
    elif kind == "str_list" and isinstance(value, list) and all(isinstance(v, str) for v in value):
        return tuple(value)
    raise ConfigError(f"{path}: expected {kind.replace('_', ' ')}")


def _section(doc: Mapping[str, Any], name: str) -> Mapping[str, Any]:
    value = doc.get(name, {})
    if not isinstance(value, Mapping):
        raise ConfigError(f"{name}: expected a table")
    return value


def _build_dataclass(cls: type[Any], section: Mapping[str, Any], prefix: str) -> Any:
    hints = typing.get_type_hints(cls)
    known = {f.name for f in fields(cls)}
    unknown = sorted(set(section) - known)
    if unknown:
        raise ConfigError(f"unknown key '{prefix}.{unknown[0]}'")
    kwargs = {k: _coerce(_kind(hints[k]), v, f"{prefix}.{k}") for k, v in section.items()}
    return cls(**kwargs)


def _check_keys(section: Mapping[str, Any], allowed: frozenset[str], prefix: str) -> None:
    unknown = sorted(set(section) - allowed)
    if unknown:
        raise ConfigError(f"unknown key '{prefix}.{unknown[0]}'")


def _validate_limits(limits: Limits) -> None:
    for f in fields(limits):
        value = getattr(limits, f.name)
        minimum = 0 if f.name == "max_depth" else 1
        if value < minimum:
            raise ConfigError(f"limits.{f.name}: must be >= {minimum}")


def _validate_ai(ai: AIConfig) -> None:
    if ai.provider not in _AI_PROVIDERS:
        raise ConfigError(f"ai.provider: must be one of {sorted(_AI_PROVIDERS)}")
    if ai.min_severity not in _SEVERITIES:
        raise ConfigError("ai.min_severity: invalid severity")
    if ai.timeout_s <= 0:
        raise ConfigError("ai.timeout_s: must be > 0")
    for name in ("max_retries", "max_payload_bytes", "max_findings_sent", "max_output_tokens"):
        if getattr(ai, name) < 0:
            raise ConfigError(f"ai.{name}: must be >= 0")


def _validate_intel(intel: IntelConfig) -> None:
    bad = [p for p in intel.providers if p not in INTEL_PROVIDERS]
    if bad:
        raise ConfigError(f"intel.providers: unknown provider, allowed {list(INTEL_PROVIDERS)}")
    if intel.min_severity not in _SEVERITIES:
        raise ConfigError("intel.min_severity: invalid severity")
    if intel.timeout_s <= 0 or intel.max_total_s <= 0:
        raise ConfigError("intel.timeout_s / intel.max_total_s: must be > 0")
    if intel.vt_requests_per_minute < 1 or intel.vt_malicious_min < 1:
        raise ConfigError("intel.vt_requests_per_minute / intel.vt_malicious_min: must be >= 1")
    for name in ("max_hashes", "max_network", "cache_ttl_hours"):
        if getattr(intel, name) < 0:
            raise ConfigError(f"intel.{name}: must be >= 0")


def _validate_report(report: ReportConfig) -> None:
    bad = [f for f in report.formats if f not in _REPORT_FORMATS]
    if bad:
        raise ConfigError(f"report.formats: unknown format, allowed {sorted(_REPORT_FORMATS)}")
    if report.min_severity not in _SEVERITIES:
        raise ConfigError("report.min_severity: invalid severity")
    if report.tlp not in TLP_LEVELS:
        raise ConfigError(f"report.tlp: must be one of {list(TLP_LEVELS)}")


def _check_id_table(value: Any, path: str, check: Callable[[Any, str], Any]) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        raise ConfigError(f"{path}: expected a table")
    out: dict[str, Any] = {}
    for key, item in value.items():
        if not CHECK_ID_RE.match(str(key)):
            raise ConfigError(f"{path}: '{key}' is not a check id (FAM-NNN)")
        out[str(key)] = check(item, f"{path}.{key}")
    return out


def _param_value(value: Any, path: str) -> object:
    scalar = (bool, int, float, str)
    if isinstance(value, scalar):
        return value
    if isinstance(value, list) and all(isinstance(v, scalar) for v in value):
        return list(value)
    raise ConfigError(f"{path}: parameters must be scalars or arrays of scalars")


def _params_table(value: Any, path: str) -> dict[str, object]:
    if not isinstance(value, Mapping):
        raise ConfigError(f"{path}: expected a table")
    out: dict[str, object] = {}
    for key, item in value.items():
        if not _PARAM_RE.match(str(key)):
            raise ConfigError(f"{path}: invalid parameter name '{key}'")
        out[str(key)] = _param_value(item, f"{path}.{key}")
    return out


def _severity_value(value: Any, path: str) -> str:
    if not isinstance(value, str) or value not in _SEVERITIES:
        raise ConfigError(f"{path}: invalid severity")
    return value


def _points_value(value: Any, path: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ConfigError(f"{path}: expected a number")
    if not -100 <= value <= 100:
        raise ConfigError(f"{path}: must be within -100..100")
    return float(value)


def _str_items(items: tuple[str, ...], path: str, pattern: re.Pattern[str] | None) -> None:
    for item in items:
        if not item or len(item) > 256:
            raise ConfigError(f"{path}: empty or too long entry")
        if pattern is not None and not pattern.match(item):
            raise ConfigError(f"{path}: invalid entry")


_CHECKS_KEYS: Final = frozenset(
    {
        "enable",
        "disable",
        "archive_passwords",
        "yara_rule_dirs",
        "installer_allowlist",
        "params",
        "severity",
    }
)


def _build_checks(section: Mapping[str, Any], limits: Limits) -> dict[str, Any]:
    _check_keys(section, _CHECKS_KEYS, "checks")
    out: dict[str, Any] = {}
    for key in ("enable", "disable", "archive_passwords", "yara_rule_dirs", "installer_allowlist"):
        if key in section:
            out[key] = _coerce("str_list", section[key], f"checks.{key}")
    for key in ("enable", "disable"):
        _str_items(out.get(key, ()), f"checks.{key}", _GLOB_RE)
    passwords = out.get("archive_passwords", ())
    _str_items(passwords, "checks.archive_passwords", None)
    if len(passwords) > limits.max_archive_passwords:
        raise ConfigError(
            f"checks.archive_passwords: at most {limits.max_archive_passwords} entries"
        )
    out["check_params"] = _check_id_table(section.get("params", {}), "checks.params", _params_table)
    out["severity_overrides"] = _check_id_table(
        section.get("severity", {}), "checks.severity", _severity_value
    )
    return out


def _build_scoring(section: Mapping[str, Any]) -> dict[str, Any]:
    _check_keys(section, frozenset({"policy_profile", "weights_file", "check_points"}), "scoring")
    out: dict[str, Any] = {}
    if "policy_profile" in section:
        profile = _coerce("str", section["policy_profile"], "scoring.policy_profile")
        if profile not in _POLICY_PROFILES:
            raise ConfigError(f"scoring.policy_profile: must be one of {sorted(_POLICY_PROFILES)}")
        out["policy_profile"] = profile
    if "weights_file" in section:
        out["weights_file"] = _coerce("opt_str", section["weights_file"], "scoring.weights_file")
    out["score_overrides"] = _check_id_table(
        section.get("check_points", {}), "scoring.check_points", _points_value
    )
    return out


#: ``[section] key`` -> ``MalscopeConfig`` field for simple string-list/string sections.
_SIMPLE: Final[dict[str, dict[str, tuple[str, str]]]] = {
    "targeting": {"keywords": ("targeting_keywords", "str_list")},
    "ioc": {"allowlist": ("ioc_allowlist", "str_list")},
    "plugins": {"allow": ("allowed_plugins", "str_list")},
    "paths": {"temp_root": ("temp_root", "opt_str")},
}
_TOP_LEVEL: Final = frozenset(
    {"limits", "ai", "intel", "redaction", "report", "checks", "scoring", *_SIMPLE}
)


def _build_simple(doc: Mapping[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for name, mapping in _SIMPLE.items():
        section = _section(doc, name)
        _check_keys(section, frozenset(mapping), name)
        for key, (target, kind) in mapping.items():
            if key in section:
                out[target] = _coerce(kind, section[key], f"{name}.{key}")
    for item in out.get("allowed_plugins", ()):
        if not _DIST_RE.match(item):
            raise ConfigError("plugins.allow: invalid distribution name")
    _str_items(out.get("targeting_keywords", ()), "targeting.keywords", None)
    _str_items(out.get("ioc_allowlist", ()), "ioc.allowlist", None)
    return out


def build_config(doc: Mapping[str, Any]) -> MalscopeConfig:
    """Validate a complete (merged) document and build :class:`MalscopeConfig`.

    Raises:
        ConfigError: Unknown key, wrong type or invalid value.
    """
    assert_no_secrets(doc)
    unknown = sorted(set(doc) - _TOP_LEVEL)
    if unknown:
        raise ConfigError(f"unknown section '{unknown[0]}'")
    limits = _build_dataclass(Limits, _section(doc, "limits"), "limits")
    _validate_limits(limits)
    ai = _build_dataclass(AIConfig, _section(doc, "ai"), "ai")
    _validate_ai(ai)
    intel = _build_dataclass(IntelConfig, _section(doc, "intel"), "intel")
    _validate_intel(intel)
    redaction = _build_dataclass(RedactionConfig, _section(doc, "redaction"), "redaction")
    _str_items(redaction.org_keywords, "redaction.org_keywords", None)
    _str_items(redaction.internal_domains, "redaction.internal_domains", None)
    report = _build_dataclass(ReportConfig, _section(doc, "report"), "report")
    _validate_report(report)
    kwargs: dict[str, Any] = {
        "limits": limits,
        "ai": ai,
        "intel": intel,
        "redaction": redaction,
        "report": report,
        **_build_checks(_section(doc, "checks"), limits),
        **_build_scoring(_section(doc, "scoring")),
        **_build_simple(doc),
    }
    return MalscopeConfig(**kwargs)


def config_sha256(config: MalscopeConfig) -> str:
    """Return the SHA256 of the canonical JSON form of ``config``."""
    return hashlib.sha256(dumps(config).encode("ascii")).hexdigest()


# --------------------------------------------------------------------------- #
# Entry point
# --------------------------------------------------------------------------- #


def _truthy(value: str | None) -> bool:
    return value is not None and value.strip().lower() in _TRUE


def _env_layer(env: Mapping[str, str]) -> tuple[dict[str, Any], bool, str]:
    layer: dict[str, Any] = {}
    offline = _truthy(env.get(OFFLINE_ENV))
    if offline or _truthy(env.get(NO_AI_ENV)):
        layer["ai"] = {"enabled": False}
    if offline or _truthy(env.get(NO_INTEL_ENV)):
        layer["intel"] = {"enabled": False}
    log_format = env.get(LOG_FORMAT_ENV, "text") or "text"
    if log_format not in ("text", "json"):
        raise ConfigError(f"{LOG_FORMAT_ENV}: must be 'text' or 'json'")
    return layer, offline, log_format


def load_config(
    *,
    config_file: str | os.PathLike[str] | None = None,
    cli_overrides: Mapping[str, Any] | None = None,
    environ: Mapping[str, str] | None = None,
    use_user_config: bool = True,
    user_config: str | os.PathLike[str] | None = None,
) -> LoadedConfig:
    """Load, merge and validate configuration from all sources (FR-44..47).

    Args:
        config_file: ``--config FILE`` (falls back to ``MALSCOPE_CONFIG``).
        cli_overrides: CLI values in TOML document shape (highest precedence).
        environ: Environment (default ``os.environ``); only ``MALSCOPE_*``
            switches are read here, never the API key.
        use_user_config: Load ``~/.config/malscope/config.toml`` if it exists.
        user_config: Override the user config location (tests).

    Raises:
        ConfigError: Any invalid source (the CLI exits with code 2).
    """
    env = os.environ if environ is None else environ
    warnings: list[str] = []
    defaults = default_document()
    layers: list[tuple[str, dict[str, Any]]] = [("defaults", defaults)]
    if use_user_config:
        path = Path(user_config) if user_config is not None else user_config_path(env)
        if path is not None and path.is_file():
            layers.append((str(path), parse_toml(_read_file(path, warnings), str(path))))
    explicit = config_file if config_file is not None else env.get(CONFIG_ENV) or None
    if explicit is not None:
        path = Path(explicit)
        if not path.is_file():
            raise ConfigError(f"config file {path} does not exist")
        layers.append((f"--config {path}", parse_toml(_read_file(path, warnings), str(path))))
    env_layer, offline, log_format = _env_layer(env)
    if env_layer:
        layers.append(("env", env_layer))
    if cli_overrides:
        assert_no_secrets(cli_overrides)
        layers.append(("cli", dict(cli_overrides)))
    merged: dict[str, Any] = {}
    for source, layer in layers:
        try:
            build_config(merge_documents(defaults, layer))
        except ConfigError as exc:
            raise ConfigError(f"{source}: {exc}") from exc
        merged = merge_documents(merged, layer)
    config = build_config(merged)
    return LoadedConfig(
        config=config,
        sources=tuple(s for s, _ in layers),
        sha256=config_sha256(config),
        warnings=tuple(warnings),
        offline=offline,
        log_format=log_format,
        layers=tuple(layers),
    )
