"""Configuration schema (TOML, ADR-09) - loader implemented by WP-1, AI part used by WP-5.

Only the *shape* and the secret-key guard are fixed here. Precedence (FR-44):
CLI > ``MALSCOPE_*`` env > ``--config`` file > ``~/.config/malscope/config.toml``
> defaults. Config is never auto-loaded from the scanned directory or CWD (SEC-80).
"""

from __future__ import annotations

import os
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any, Final

from malscope.core.errors import ConfigError
from malscope.safety.limits import Limits

__all__ = [
    "AI_KEY_ENV",
    "ANTHROPIC_KEY_ENV",
    "TLP_LEVELS",
    "TLP_NO_HASHES",
    "AIConfig",
    "MalscopeConfig",
    "RedactionConfig",
    "ReportConfig",
    "assert_no_secrets",
    "resolve_api_key",
]

AI_KEY_ENV: Final = "MALSCOPE_AI_API_KEY"
ANTHROPIC_KEY_ENV: Final = "ANTHROPIC_API_KEY"
#: Traffic Light Protocol 2.0 labels accepted by ``--tlp`` / ``[report] tlp``.
TLP_LEVELS: Final = ("clear", "green", "amber", "amber+strict", "red")
#: Levels at which nothing (not even hashes) leaves the host towards the AI.
TLP_NO_HASHES: Final = frozenset({"amber+strict", "red"})

#: Keys that must never appear in a config file (ADR-09, SEC-70).
_SECRET_KEY_RE: Final = re.compile(
    r"(?i)(api[_-]?key|secret|token|password_hash|authorization|bearer|x-api-key)"
)
#: Allowed despite matching the pattern (they are not secrets).
_SECRET_KEY_ALLOW: Final = frozenset({"allow_anthropic_env_key", "max_output_tokens"})


@dataclass(frozen=True, slots=True)
class AIConfig:
    """``[ai]`` section (ADR-04/05). No temperature/top_p fields on purpose."""

    enabled: bool = True
    allow_anthropic_env_key: bool = False
    provider: str = "anthropic"
    model: str = "claude-sonnet-5-5"
    effort: str = "medium"
    thinking: str = "adaptive"
    timeout_s: float = 60.0
    max_retries: int = 2
    max_output_tokens: int = 8000
    prompt_version: str = "malscope-score-v1.1.0"
    prompt_cache: bool = True
    min_severity: str = "low"
    share_deterministic: bool = True
    send_hashes: bool = True
    max_payload_bytes: int = 32_768
    max_findings_sent: int = 80
    max_evidence_chars_per_finding: int = 256
    divergence_threshold: int = 30
    critical_floor: int = 70


#: Threat-intelligence providers known to ``[intel] providers``.
INTEL_PROVIDERS: Final = ("virustotal", "malwarebazaar", "urlhaus", "threatfox", "abuseipdb")


@dataclass(frozen=True, slots=True)
class IntelConfig:
    """``[intel]`` section: passive threat-intelligence lookups of important IOCs.

    API keys come only from the environment (``MALSCOPE_VT_API_KEY``,
    ``MALSCOPE_ABUSECH_API_KEY``, ``MALSCOPE_ABUSEIPDB_API_KEY``); a provider
    without a key is skipped. Nothing is uploaded; ``--offline``, ``--no-intel``
    and TLP ``amber+strict``/``red`` disable the stage.
    """

    enabled: bool = True
    providers: tuple[str, ...] = INTEL_PROVIDERS
    #: A network IOC is looked up only when linked to a finding of this severity or higher.
    min_severity: str = "medium"
    #: File hashes per report (the submitted file counts as one).
    max_hashes: int = 3
    #: URL/domain/IP indicators per report.
    max_network: int = 5
    #: Also look up hashes that are merely mentioned in the content.
    query_embedded_hashes: bool = False
    timeout_s: float = 15.0
    #: Wall-clock budget for all lookups of one report; the rest is marked skipped.
    max_total_s: float = 150.0
    #: VirusTotal public API: 4 requests per minute.
    vt_requests_per_minute: int = 4
    #: VirusTotal engines flagging an indicator before it counts as malicious.
    vt_malicious_min: int = 3
    #: 0 disables the on-disk answer cache.
    cache_ttl_hours: int = 24


@dataclass(frozen=True, slots=True)
class RedactionConfig:
    """``[redaction]`` section (NFR-04)."""

    enabled: bool = True
    org_keywords: tuple[str, ...] = ()
    internal_domains: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class ReportConfig:
    """``[report]`` section."""

    formats: tuple[str, ...] = ("console", "json")
    out_dir: str = "./malscope-reports"
    min_severity: str = "info"
    #: Traffic Light Protocol of the case (SEC-60, A-7, SECBUG-11): ``red`` never
    #: calls the AI; ``amber+strict``/``red`` never send hashes; reports carry it.
    tlp: str = "amber"


@dataclass(frozen=True, slots=True)
class MalscopeConfig:
    """Effective configuration after merging all sources."""

    limits: Limits = field(default_factory=Limits)
    ai: AIConfig = field(default_factory=AIConfig)
    redaction: RedactionConfig = field(default_factory=RedactionConfig)
    intel: IntelConfig = field(default_factory=IntelConfig)
    report: ReportConfig = field(default_factory=ReportConfig)
    enable: tuple[str, ...] = ()
    disable: tuple[str, ...] = ()
    check_params: Mapping[str, Mapping[str, object]] = field(default_factory=dict)
    severity_overrides: Mapping[str, str] = field(default_factory=dict)
    score_overrides: Mapping[str, float] = field(default_factory=dict)
    archive_passwords: tuple[str, ...] = ("infected", "malware", "virus")
    yara_rule_dirs: tuple[str, ...] = ()
    targeting_keywords: tuple[str, ...] = ()
    ioc_allowlist: tuple[str, ...] = ()
    installer_allowlist: tuple[str, ...] = ()
    allowed_plugins: tuple[str, ...] = ()
    temp_root: str | None = None
    #: ``[scoring] policy_profile`` (``prd`` | ``strict``, 05_ARCHITECTURE 13.6).
    policy_profile: str = "prd"
    #: ``[scoring] weights_file`` override of the packaged ``weights.toml``.
    weights_file: str | None = None


def assert_no_secrets(doc: Mapping[str, Any], path: str = "") -> None:
    """Fail if a config document contains a secret-looking key (ADR-09).

    Raises:
        ConfigError: Naming the offending key path, never its value.
    """
    for key, value in doc.items():
        full = f"{path}.{key}" if path else str(key)
        if str(key) not in _SECRET_KEY_ALLOW and _SECRET_KEY_RE.search(str(key)):
            raise ConfigError(
                f"secret-like key '{full}' is not allowed in config files; use an environment "
                f"variable ({AI_KEY_ENV}, MALSCOPE_VT_API_KEY, MALSCOPE_ABUSECH_API_KEY, "
                "MALSCOPE_ABUSEIPDB_API_KEY)"
            )
        if isinstance(value, Mapping):
            assert_no_secrets(value, full)


def resolve_api_key(
    ai: AIConfig, environ: Mapping[str, str] | None = None, *, use_store: bool = False
) -> tuple[str | None, str]:
    """Pick the API key according to ADR-04.

    Order: ``MALSCOPE_AI_API_KEY``, ``ANTHROPIC_API_KEY`` (when allowed), then,
    with ``use_store``, the key saved by ``malscope auth login`` (OS credential
    store or private file, :mod:`malscope.credentials`).

    Returns:
        ``(key_or_None, source)`` where source is ``MALSCOPE_AI_API_KEY``,
        ``ANTHROPIC_API_KEY``, ``keychain``, ``credentials_file`` or
        ``no_api_key``. The caller wraps the key in a secret holder, deletes
        both variables from ``os.environ`` before spawning workers (SEC-72)
        and never logs it.
    """
    env = os.environ if environ is None else environ
    key = env.get(AI_KEY_ENV)
    if key:
        return key, AI_KEY_ENV
    if ai.allow_anthropic_env_key:
        key = env.get(ANTHROPIC_KEY_ENV)
        if key:
            return key, ANTHROPIC_KEY_ENV
    if use_store:
        from malscope import credentials

        stored, source = credentials.lookup("ai", environ={})
        if stored:
            return stored, "keychain" if source == "keychain" else "credentials_file"
    return None, "no_api_key"
