"""IOC collection from pattern evidence (FR-40, 05_ARCHITECTURE 10 step A8).

An evidence item is an IOC when its ``pattern_id`` names an IOC kind:
``ioc.<kind>`` (e.g. ``ioc.url``) or ``IOC_<KIND>_<NN>`` (e.g. ``IOC_URL_01``),
with kind in :data:`IOC_KINDS`. Values stay *raw* (not defanged); renderers
defang them for humans (SEC-55). The configured allowlist removes domains
(and URLs/e-mails on them); the total is capped at ``max_iocs_per_root``.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Final
from urllib.parse import urlsplit

from malscope.core.models import IOC, Finding

__all__ = ["IOC_KINDS", "collect_iocs", "ioc_kind"]

IOC_KINDS: Final = frozenset(
    {"url", "domain", "ipv4", "ipv6", "email", "hash", "path", "registry", "mutex"}
)


def ioc_kind(pattern_id: str | None) -> str | None:
    """Return the IOC kind encoded in ``pattern_id`` or ``None``."""
    if not pattern_id:
        return None
    if pattern_id.startswith("ioc."):
        kind = pattern_id[4:].split(".", 1)[0].lower()
    elif pattern_id.startswith("IOC_"):
        kind = pattern_id[4:].split("_", 1)[0].lower()
    else:
        return None
    return kind if kind in IOC_KINDS else None


def _host(kind: str, value: str) -> str | None:
    if kind == "domain":
        return value.lower().rstrip(".")
    if kind == "url":
        try:
            return (urlsplit(value).hostname or "").lower() or None
        except ValueError:
            return None
    if kind == "email" and "@" in value:
        return value.rsplit("@", 1)[1].lower()
    return None


def _allowed(kind: str, value: str, allowlist: frozenset[str]) -> bool:
    host = _host(kind, value)
    if host is None:
        return False
    return any(host == a or host.endswith("." + a) for a in allowlist)


@dataclass(slots=True)
class _Acc:
    kind: str
    value: str
    artifact_id: str
    first_offset: int | None
    occurrences: int = 0
    finding_ids: list[str] = field(default_factory=list)


def collect_iocs(
    findings: Iterable[Finding],
    *,
    allowlist: Iterable[str] = (),
    max_iocs: int = 10_000,
    extra: Iterable[IOC] = (),
) -> tuple[IOC, ...]:
    """Build the deduplicated IOC list (key: kind, value, artifact)."""
    allow = frozenset(a.lower().strip(".") for a in allowlist if a)
    acc: dict[tuple[str, str, str], _Acc] = {}
    for finding in findings:
        for ev in finding.evidence:
            kind = ioc_kind(ev.pattern_id)
            if kind is None or not ev.value or _allowed(kind, ev.value, allow):
                continue
            key = (kind, ev.value, finding.artifact_id)
            item = acc.get(key)
            if item is None:
                offset = ev.offsets[0] if ev.offsets else None
                item = acc[key] = _Acc(kind, ev.value, finding.artifact_id, offset)
            item.occurrences += ev.occurrences
            if finding.id not in item.finding_ids:
                item.finding_ids.append(finding.id)
    out = [
        IOC(
            kind=a.kind,
            value=a.value,
            artifact_id=a.artifact_id,
            finding_ids=tuple(a.finding_ids),
            first_offset=a.first_offset,
            occurrences=a.occurrences,
        )
        for a in acc.values()
    ]
    for ioc in extra:
        known = (ioc.kind, ioc.value, ioc.artifact_id) in acc
        if ioc.kind in IOC_KINDS and not known and not _allowed(ioc.kind, ioc.value, allow):
            out.append(ioc)
    out.sort(key=lambda i: (i.artifact_id, i.kind, i.value))
    return tuple(out[:max_iocs])
