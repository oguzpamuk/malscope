"""Shared helpers for WP-3 checks: outcomes, evidence merging, entropy, byte scanning.

Nothing here parses a format; helpers only measure bytes or shape results.
"""

from __future__ import annotations

import math
from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import replace
from typing import Final

from malscope.core.check import CheckOutcome
from malscope.core.context import ByteView, CheckContext
from malscope.core.enums import EvidenceForm, EvidenceKind, LocationKind, Severity
from malscope.core.models import MAX_EVIDENCE_ITEMS, Evidence, FindingDraft, Location
from malscope.safety.limits import Budget

__all__ = [
    "SCAN_WINDOW",
    "entropy",
    "entropy_sampled",
    "ev",
    "finish",
    "hex_head",
    "merge_evidence",
    "multi_find",
    "string_kind",
]

#: Window used by byte scans (each window overlaps by the longest needle).
SCAN_WINDOW: Final = 8 * 1024 * 1024


def entropy(data: bytes) -> float:
    """Return the Shannon entropy of ``data`` in bits per byte (0.0 for empty data)."""
    total = len(data)
    if not total:
        return 0.0
    return _entropy_counts(Counter(data).values(), total)


def _entropy_counts(counts: Iterable[int], total: int) -> float:
    acc = 0.0
    for c in counts:
        p = c / total
        acc -= p * math.log2(p)
    return acc


def entropy_sampled(
    view: ByteView,
    offset: int = 0,
    length: int | None = None,
    *,
    max_bytes: int = 32 * 1024 * 1024,
    chunk: int = 128 * 1024,
    budget: Budget | None = None,
) -> tuple[float, int]:
    """Entropy of a byte range; ranges above ``max_bytes`` are sampled deterministically.

    Returns:
        ``(entropy, bytes_measured)``.
    """
    size = view.size - offset if length is None else min(length, view.size - offset)
    if size <= 0:
        return 0.0, 0
    counts: Counter[int] = Counter()
    if size <= max_bytes:
        pos = offset
        while pos < offset + size:
            if budget is not None:
                budget.check()
            block = view.read(pos, min(SCAN_WINDOW, offset + size - pos))
            counts.update(block)
            pos += len(block)
        return _entropy_counts(counts.values(), size), size
    n_chunks = max(1, max_bytes // chunk)
    step = (size - chunk) // max(1, n_chunks - 1)
    measured = 0
    for i in range(n_chunks):
        if budget is not None:
            budget.check()
        block = view.read(offset + i * step, chunk)
        counts.update(block)
        measured += len(block)
    return _entropy_counts(counts.values(), measured), measured


def hex_head(data: bytes, n: int = 16) -> str:
    """Return the first ``n`` bytes as spaced hex (``4d 5a 90 00``)."""
    return " ".join(f"{b:02x}" for b in data[:n])


def string_kind(ctx: CheckContext) -> EvidenceKind:
    """Evidence kind for string matches: ``decoded-string`` inside decoded children."""
    extraction = ctx.artifact.extraction or ctx.node.extraction
    if extraction is not None and extraction.is_decoded:
        return EvidenceKind.DECODED_STRING
    return EvidenceKind.STATIC_STRING


def ev(
    form: EvidenceForm,
    value: str,
    *,
    kind: EvidenceKind = EvidenceKind.STATIC_STRUCTURE,
    offset: int | None = None,
    loc: LocationKind | None = None,
    pattern_id: str | None = None,
    raises: bool = False,
    section: str | None = None,
    path: str | None = None,
    line: int | None = None,
    resource_id: str | None = None,
    length: int | None = None,
    hex_preview: str | None = None,
) -> Evidence:
    """Shorthand :class:`Evidence` constructor with an optional location."""
    location = None
    if loc is not None or offset is not None:
        location = Location(
            kind=loc or LocationKind.OFFSET,
            offset=offset,
            length=length,
            path=path,
            section=section,
            line=line,
            resource_id=resource_id,
        )
    return Evidence(
        form=form,
        value=value,
        kind=kind,
        location=location,
        pattern_id=pattern_id,
        offsets=(offset,) if offset is not None else (),
        raises_severity=raises,
        hex_preview=hex_preview,
    )


def merge_evidence(items: Iterable[Evidence]) -> tuple[tuple[Evidence, ...], int]:
    """Merge items with the same ``(form, normalised value)`` and order them.

    Occurrences are summed, the first five offsets kept and ``raises_severity``
    OR-ed. Order: severity-raising items first, then first offset, then input
    order. At most :data:`MAX_EVIDENCE_ITEMS` are returned (ADR-02).

    Returns:
        ``(evidence, total_distinct)``.
    """
    merged: dict[tuple[str, str], Evidence] = {}
    order: dict[tuple[str, str], int] = {}
    for item in items:
        key = item.dedup_key
        prev = merged.get(key)
        if prev is None:
            merged[key] = item
            order[key] = len(order)
            continue
        offsets = tuple(dict.fromkeys(prev.offsets + item.offsets))[:5]
        merged[key] = replace(
            prev,
            occurrences=prev.occurrences + item.occurrences,
            offsets=offsets,
            raises_severity=prev.raises_severity or item.raises_severity,
        )

    def sort_key(k: tuple[str, str]) -> tuple[int, int, int]:
        e = merged[k]
        first = e.offsets[0] if e.offsets else 1 << 62
        return (0 if e.raises_severity else 1, first, order[k])

    keys = sorted(merged, key=sort_key)
    return tuple(merged[k] for k in keys[:MAX_EVIDENCE_ITEMS]), len(keys)


def finish(
    evidence: Iterable[Evidence],
    *,
    severity: Severity | None = None,
    reason: str | None = None,
    detail: str | None = None,
    title: str | None = None,
    extra_attack: Sequence[str] = (),
    metrics: Mapping[str, int] | None = None,
) -> CheckOutcome:
    """Return ``passed`` for no evidence, else a single-draft ``hit`` (ADR-02).

    Raises:
        ValueError: If ``severity`` is given without ``reason`` (FR-27).
    """
    items, total = merge_evidence(evidence)
    extra = dict(metrics or {})
    if not items:
        return CheckOutcome.passed(**extra)
    if severity is not None and not reason:
        raise ValueError("severity override requires a severity_reason")
    if total > len(items):
        extra["evidence_total"] = total
    return CheckOutcome.hit(
        FindingDraft(
            evidence=items,
            severity=severity,
            severity_reason=reason if severity is not None else None,
            detail=detail,
            title=title,
            extra_attack=tuple(extra_attack),
        ),
        **extra,
    )


def multi_find(
    view: ByteView,
    needles: Sequence[bytes],
    *,
    budget: Budget | None = None,
    start: int = 0,
    end: int | None = None,
    max_hits: int = 64,
) -> dict[bytes, list[int]]:
    """Find all offsets of several literal needles in one windowed pass.

    Args:
        view: Bytes to scan.
        needles: Literal byte strings (non-empty).
        budget: Root budget, checked once per window.
        start: First offset to scan.
        end: End offset (exclusive); default: end of data.
        max_hits: Maximum offsets recorded per needle.

    Returns:
        Mapping needle -> sorted offsets (only needles that were found).
    """
    stop = view.size if end is None else min(end, view.size)
    overlap = max((len(n) for n in needles), default=1) - 1
    found: dict[bytes, list[int]] = {}
    pos = max(0, start)
    while pos < stop:
        if budget is not None:
            budget.check()
        length = min(SCAN_WINDOW + overlap, stop - pos)
        chunk = view.read(pos, length)
        limit = min(SCAN_WINDOW, stop - pos)
        for needle in needles:
            hits = found.get(needle)
            if hits is not None and len(hits) >= max_hits:
                continue
            idx = chunk.find(needle)
            while 0 <= idx < limit:
                found.setdefault(needle, []).append(pos + idx)
                if len(found[needle]) >= max_hits:
                    break
                idx = chunk.find(needle, idx + 1)
        pos += limit
    return found
