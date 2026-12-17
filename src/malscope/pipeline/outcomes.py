"""Helpers shared by the artifact engine (worker) and the correlation runner.

* :class:`CheckRunner` runs one check in a daemon thread and waits with a
  timeout (SEC-03 L2). Python threads cannot be killed: if the thread is
  still alive after the timeout the caller marks the worker *dirty*.
* :func:`outcome_to_result` validates a :class:`CheckOutcome` (state table
  row 11) and converts it into a :class:`CheckResult` plus drafts.
* :func:`exception_detail` renders ``"<ExcType>: <for_log(msg)>"`` (no traceback).
"""

from __future__ import annotations

import threading
from collections.abc import Callable, Mapping
from dataclasses import dataclass, replace
from typing import Final, Generic, TypeVar

from malscope.core.check import CheckOutcome, CheckSpec
from malscope.core.enums import CheckStatus, LimitName, SkipReason
from malscope.core.models import CheckResult, FindingDraft, LimitEvent
from malscope.safety.limits import Limits
from malscope.safety.text import for_log

__all__ = [
    "MAX_DRAFTS_PER_OUTCOME",
    "MAX_EVIDENCE_PER_DRAFT",
    "CallResult",
    "CheckRunner",
    "exception_detail",
    "limit_event_for",
    "outcome_to_result",
]

T = TypeVar("T")

#: ADR-02: normally one draft; extra drafts are merged by aggregate.
MAX_DRAFTS_PER_OUTCOME: Final = 8
#: Evidence kept per draft before aggregate dedup (aggregate keeps <= 20).
MAX_EVIDENCE_PER_DRAFT: Final = 100
_DETAIL_CHARS: Final = 200

_LIMIT_FIELDS: Final[dict[LimitName, str]] = {
    LimitName.ROOT_SIZE: "max_root_size",
    LimitName.DEPTH: "max_depth",
    LimitName.CHILDREN_PER_ARTIFACT: "max_children_per_artifact",
    LimitName.ARTIFACTS_PER_ROOT: "max_artifacts_per_root",
    LimitName.TOTAL_UNPACKED_BYTES: "max_total_unpacked_bytes",
    LimitName.COMPRESSION_RATIO: "max_compression_ratio",
    LimitName.ROOT_TIMEOUT: "root_timeout_s",
    LimitName.CHECK_TIMEOUT: "check_timeout_s",
    LimitName.MEMORY: "memory_bytes",
    LimitName.ENTRY_SIZE: "max_entry_size",
    LimitName.DECODE_LAYERS: "max_decode_layers",
    LimitName.PDF_FILTER_CHAIN: "max_pdf_filter_chain",
    LimitName.PDF_STREAM_OUTPUT: "max_pdf_stream_output",
    LimitName.ARCHIVE_ENTRIES_LISTED: "max_archive_entries_listed",
    LimitName.STRINGS: "max_strings_per_artifact",
    LimitName.IOCS: "max_iocs_per_root",
    LimitName.FINDINGS: "max_findings_per_root",
    LimitName.PARSE_DEPTH: "max_parse_depth",
    LimitName.IPC_MESSAGE: "max_ipc_message_bytes",
    LimitName.FILES_PER_SCAN: "max_files_per_scan",
    LimitName.ARTIFACT_TIMEOUT: "artifact_timeout_s",
}


def limit_event_for(
    limit: LimitName, limits: Limits, artifact_id: str | None, detail: str = ""
) -> LimitEvent:
    """Build a :class:`LimitEvent` using the configured threshold for ``limit``."""
    threshold = int(getattr(limits, _LIMIT_FIELDS.get(limit, ""), 0) or 0)
    return LimitEvent(
        limit=limit,
        threshold=threshold,
        observed=threshold,
        artifact_id=artifact_id,
        detail=for_log(detail, _DETAIL_CHARS),
    )


def exception_detail(exc: BaseException) -> str:
    """``"<ExcType>: <sanitised message>"`` without traceback (05_ARCHITECTURE 17.2)."""
    text = str(exc)
    name = type(exc).__name__
    return f"{name}: {for_log(text, _DETAIL_CHARS)}" if text else name


@dataclass(frozen=True, slots=True)
class CallResult(Generic[T]):
    """Outcome of :meth:`CheckRunner.call`.

    Attributes:
        value: Return value when the call finished normally.
        error: Exception raised by the call.
        timed_out: True if the call did not finish within the timeout.
        thread_alive: True if the thread is still running (worker becomes dirty).
    """

    value: T | None = None
    error: BaseException | None = None
    timed_out: bool = False
    thread_alive: bool = False


class CheckRunner:
    """Runs a callable in a daemon thread with a timeout (SEC-03 L2).

    Args:
        grace_s: Extra wait after the timeout before declaring the thread stuck.
    """

    def __init__(self, grace_s: float = 0.05) -> None:
        self.grace_s = grace_s

    def call(self, fn: Callable[[], T], timeout_s: float) -> CallResult[T]:
        """Run ``fn`` and wait at most ``timeout_s`` seconds."""
        box: dict[str, object] = {}
        done = threading.Event()

        def target() -> None:
            try:
                box["value"] = fn()
            except BaseException as exc:
                box["error"] = exc
            finally:
                done.set()

        thread = threading.Thread(target=target, name="malscope-check", daemon=True)
        thread.start()
        if not done.wait(timeout_s):
            thread.join(self.grace_s)
            if not done.is_set():
                return CallResult(timed_out=True, thread_alive=thread.is_alive())
        error = box.get("error")
        if isinstance(error, BaseException):
            return CallResult(error=error)
        return CallResult(value=box.get("value"))  # type: ignore[arg-type]


def _cap_draft(draft: FindingDraft) -> FindingDraft:
    if len(draft.evidence) <= MAX_EVIDENCE_PER_DRAFT:
        return draft
    return replace(draft, evidence=draft.evidence[:MAX_EVIDENCE_PER_DRAFT])


def _invalid(
    spec: CheckSpec, artifact_id: str, why: str, ms: int
) -> tuple[CheckResult, tuple[FindingDraft, ...]]:
    return (
        CheckResult(
            check_id=spec.id,
            artifact_id=artifact_id,
            status=CheckStatus.ERROR,
            detail=f"invalid_outcome: {why}",
            duration_ms=ms,
        ),
        (),
    )


def _clean_metrics(metrics: Mapping[str, int]) -> dict[str, int]:
    return {
        str(k): int(v)
        for k, v in metrics.items()
        if isinstance(k, str) and isinstance(v, int) and not isinstance(v, bool) and v >= 0
    }


def outcome_to_result(
    spec: CheckSpec, artifact_id: str, outcome: object, duration_ms: int
) -> tuple[CheckResult, tuple[FindingDraft, ...]]:
    """Validate a check's return value (state table row 11).

    ``HIT`` drafts whose severity differs from the default must carry a
    ``severity_reason``; otherwise the pair becomes ``error: invalid_outcome``.
    Drafts and evidence counts are capped.
    """
    if not isinstance(outcome, CheckOutcome):
        return _invalid(spec, artifact_id, f"returned {type(outcome).__name__}", duration_ms)
    drafts: tuple[FindingDraft, ...] = ()
    if outcome.status is CheckStatus.HIT:
        for draft in outcome.drafts:
            item: object = draft
            if not isinstance(item, FindingDraft):
                return _invalid(spec, artifact_id, "draft is not a FindingDraft", duration_ms)
            changed = draft.severity is not None and draft.severity is not spec.default_severity
            if changed and not draft.severity_reason:
                return _invalid(spec, artifact_id, "severity_reason missing", duration_ms)
        drafts = tuple(_cap_draft(d) for d in outcome.drafts[:MAX_DRAFTS_PER_OUTCOME])
    detail = for_log(outcome.detail, _DETAIL_CHARS) if outcome.detail else None
    result = CheckResult(
        check_id=spec.id,
        artifact_id=artifact_id,
        status=outcome.status,
        skip_reason=outcome.skip_reason,
        detail=detail,
        duration_ms=duration_ms,
        metrics=_clean_metrics(outcome.metrics),
    )
    return result, drafts


def simple_result(
    spec: CheckSpec,
    artifact_id: str,
    status: CheckStatus,
    reason: SkipReason | None = None,
    detail: str | None = None,
    duration_ms: int = 0,
) -> CheckResult:
    """Build a result without drafts (not_applicable / skipped / error)."""
    return CheckResult(
        check_id=spec.id,
        artifact_id=artifact_id,
        status=status,
        skip_reason=reason,
        detail=detail,
        duration_ms=duration_ms,
    )
