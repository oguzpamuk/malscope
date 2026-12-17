"""Check-visible job configuration carried in ``WorkerJob.config_json``.

The orchestrator builds a :class:`JobConfig` from :class:`MalscopeConfig`
(limits, scan settings, enable/disable globs, plugin packages). It never
contains secrets or AI settings (SEC-72). Package names are code constants
chosen by the orchestrator's caller, never config text or sample data (SEC-31).
"""

from __future__ import annotations

import json
import logging
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from typing import Any, Final

from malscope.core.check import CheckSpec
from malscope.core.context import ScanSettings
from malscope.core.errors import SerdeError
from malscope.core.registry import CHECK_PACKAGES, CORRELATION_PACKAGES
from malscope.core.serde import dumps, loads
from malscope.safety.limits import Limits

__all__ = [
    "DEFAULT_ANALYZER_PACKAGES",
    "DEFAULT_EXTRACTOR_PACKAGES",
    "DEFAULT_TYPE_DETECTOR",
    "JobConfig",
    "PluginSet",
    "decode_job_config",
    "encode_job_config",
    "make_enabled_predicate",
]

DEFAULT_ANALYZER_PACKAGES: Final = ("malscope.analyzers",)
DEFAULT_EXTRACTOR_PACKAGES: Final = ("malscope.extractors",)
#: ``module:attr`` of the WP-2 type detector (05_ARCHITECTURE 20.2).
DEFAULT_TYPE_DETECTOR: Final = "malscope.analyzers.typedetect:detect"


@dataclass(frozen=True, slots=True)
class PluginSet:
    """Which built-in plugin packages a scan uses (production defaults).

    Tests pass their own stub packages; production code never builds this
    from user input.
    """

    check_packages: tuple[str, ...] = CHECK_PACKAGES
    analyzer_packages: tuple[str, ...] = DEFAULT_ANALYZER_PACKAGES
    extractor_packages: tuple[str, ...] = DEFAULT_EXTRACTOR_PACKAGES
    type_detector: str = DEFAULT_TYPE_DETECTOR
    correlation_packages: tuple[str, ...] = CORRELATION_PACKAGES


@dataclass(frozen=True, slots=True)
class JobConfig:
    """JSON-safe job configuration (decoded strictly in the worker)."""

    limits: Limits = field(default_factory=Limits)
    enable: tuple[str, ...] = ()
    disable: tuple[str, ...] = ()
    #: ``{"PE-003": {"min_entropy": 7.2}}`` as JSON (values are scalars/arrays).
    params_json: str = "{}"
    severity_overrides: dict[str, str] = field(default_factory=dict)
    targeting_keywords: tuple[str, ...] = ()
    ioc_allowlist: tuple[str, ...] = ()
    installer_allowlist: tuple[str, ...] = ()
    archive_passwords: tuple[str, ...] = ("infected", "malware", "virus")
    yara_rule_dirs: tuple[str, ...] = ()
    reference_time_utc: str = "1970-01-01T00:00:00Z"
    check_packages: tuple[str, ...] = CHECK_PACKAGES
    analyzer_packages: tuple[str, ...] = DEFAULT_ANALYZER_PACKAGES
    extractor_packages: tuple[str, ...] = DEFAULT_EXTRACTOR_PACKAGES
    type_detector: str = DEFAULT_TYPE_DETECTOR
    log_level: int = logging.WARNING

    def params(self) -> dict[str, dict[str, object]]:
        """Decode ``params_json`` (validated shape: ``{check_id: {name: value}}``)."""
        try:
            data: Any = json.loads(self.params_json)
        except ValueError as exc:
            raise SerdeError("params_json: invalid JSON") from exc
        if not isinstance(data, dict) or not all(isinstance(v, dict) for v in data.values()):
            raise SerdeError("params_json: expected {check_id: {name: value}}")
        return {str(k): {str(n): x for n, x in v.items()} for k, v in data.items()}

    def settings(self) -> ScanSettings:
        """Build the check-visible :class:`ScanSettings`."""
        return ScanSettings(
            params=self.params(),
            targeting_keywords=self.targeting_keywords,
            ioc_allowlist=self.ioc_allowlist,
            installer_allowlist=self.installer_allowlist,
            archive_passwords=self.archive_passwords,
            yara_rule_dirs=self.yara_rule_dirs,
            reference_time_utc=self.reference_time_utc,
        )


def encode_job_config(job: JobConfig) -> str:
    """Serialise for ``WorkerJob.config_json``."""
    return dumps(job)


def decode_job_config(text: str) -> JobConfig:
    """Strictly decode ``WorkerJob.config_json``."""
    job = loads(JobConfig, text)
    job.params()
    return job


def params_to_json(params: Mapping[str, Mapping[str, object]]) -> str:
    """Encode check params deterministically."""
    return json.dumps({k: dict(v) for k, v in params.items()}, sort_keys=True, ensure_ascii=True)


def _matches(spec: CheckSpec, globs: Iterable[str]) -> bool:
    return any(
        fnmatchcase(spec.id, g) or (spec.slug is not None and fnmatchcase(spec.slug, g))
        for g in globs
    )


def make_enabled_predicate(
    enable: tuple[str, ...], disable: tuple[str, ...]
) -> Callable[[CheckSpec], bool]:
    """Return ``spec -> enabled`` for ``--enable/--disable`` globs (id or slug, ADR-01).

    Semantics: when ``enable`` is non-empty only matching checks are enabled;
    ``disable`` always wins. Disabled checks stay registered and are counted as
    ``skipped:disabled_by_config`` (05_ARCHITECTURE 11.2).
    """

    def enabled(spec: CheckSpec) -> bool:
        if enable and not _matches(spec, enable):
            return False
        return not _matches(spec, disable)

    return enabled
