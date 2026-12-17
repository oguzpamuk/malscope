"""Shared helpers for WP-2 extractors (registration, child records, limit events)."""

from __future__ import annotations

from collections.abc import Iterable

from malscope.core.enums import LimitName, LocationKind
from malscope.core.errors import BudgetExceeded
from malscope.core.filetypes import FileType
from malscope.core.models import ExtractionRecord, LimitEvent, Location
from malscope.extractors.base import (
    EXTRACTORS,
    ChildCandidate,
    ExtractionIssue,
    Extractor,
    ExtractorSpec,
)
from malscope.safety.limits import Budget
from malscope.safety.text import display_name, raw_name_b64

__all__ = ["FATAL_LIMITS", "child", "limit_event", "parse_issue", "register_extractor"]

#: Limits that must stop the whole root (re-raised); others only skip one child.
FATAL_LIMITS = frozenset(
    {LimitName.TOTAL_UNPACKED_BYTES, LimitName.ROOT_TIMEOUT, LimitName.ARTIFACTS_PER_ROOT}
)


def register_extractor(
    name: str, version: str, applies_to: Iterable[FileType], fn: Extractor
) -> ExtractorSpec:
    """Register ``fn`` once in :data:`EXTRACTORS`."""
    spec = ExtractorSpec(name=name, version=version, applies_to=frozenset(applies_to), fn=fn)
    if name not in EXTRACTORS.names():
        EXTRACTORS.add(name, spec)
    return spec


def child(
    extractor: str,
    version: str,
    kind: LocationKind,
    data: bytes,
    *,
    name_raw: bytes | str | None = None,
    path: str | None = None,
    offset: int | None = None,
    length: int | None = None,
    object_id: int | None = None,
    resource_id: str | None = None,
    decode_chain: tuple[str, ...] = (),
    password: str | None = None,
    type_hint: FileType | None = None,
    budget: Budget | None = None,
    synthetic_name: bool = False,
) -> ChildCandidate:
    """Build a :class:`ChildCandidate`; sample names only reach display/base64 fields (SEC-21).

    Pass ``budget`` for children sliced or re-encoded without ``safety.bounded_io``
    (which already accounts its output), so every produced byte is consumed once.
    ``synthetic_name`` marks names the pipeline made up (``script0.js``); unnamed
    children (``<extractor@offset>``) are always synthetic (ANL-02).
    """
    if budget is not None:
        budget.consume(len(data))
    shown = (
        display_name(name_raw)
        if name_raw is not None
        else f"<{extractor}@{offset if offset is not None else 0}>"
    )
    loc = Location(
        kind=kind,
        offset=offset,
        length=length if length is not None else len(data),
        path=display_name(path) if path is not None else (shown if name_raw is not None else None),
        object_id=object_id,
        resource_id=resource_id,
    )
    record = ExtractionRecord(
        extractor=extractor,
        extractor_version=version,
        location=loc,
        decode_chain=decode_chain,
        name_raw_b64=raw_name_b64(name_raw) if name_raw is not None else None,
        password_used=password,
        name_synthetic=synthetic_name or name_raw is None,
    )
    return ChildCandidate(record=record, name_display=shown, data=data, type_hint=type_hint)


def parse_issue(what: str, exc: BaseException | None = None) -> ExtractionIssue:
    """Describe an unreadable container/entry (CR-07); ``exc`` adds its type and message."""
    detail = what if exc is None else f"{what}: {type(exc).__name__}: {exc}"
    return ExtractionIssue(detail[:200])


def limit_event(
    exc: BudgetExceeded, detail: str = "", observed: int = 0, threshold: int = 0
) -> LimitEvent:
    """Turn a non-fatal ``BudgetExceeded`` into a :class:`LimitEvent` (re-raise fatal ones)."""
    if exc.limit in FATAL_LIMITS:
        raise exc
    return LimitEvent(
        limit=exc.limit, threshold=threshold, observed=observed, detail=(detail or exc.detail)[:200]
    )
