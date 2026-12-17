"""Resource limits (PRD NFR-03 is authoritative, ADR-08) and the runtime budget.

``Limits`` is immutable configuration. ``Budget`` is the per-root mutable
counter object that lives inside the worker; every parser loop and every
produced chunk must call :meth:`Budget.check` / :meth:`Budget.consume`
(SEC-03 L1, SEC-11).
"""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import asdict, dataclass

from malscope.core.enums import LimitName
from malscope.core.errors import BudgetExceeded

__all__ = ["Budget", "Limits"]

_MB = 1024 * 1024
_GB = 1024 * _MB


@dataclass(frozen=True, slots=True)
class Limits:
    """Effective limits; written to ``report.limits_effective`` (SEC-10).

    The first block mirrors PRD NFR-03 one-to-one; the second block adds the
    sub-limits defined in 04_SECURITY SEC-10.
    """

    # --- PRD NFR-03 -------------------------------------------------------
    max_root_size: int = 512 * _MB
    max_depth: int = 8
    max_children_per_artifact: int = 1_000
    max_artifacts_per_root: int = 5_000
    max_total_unpacked_bytes: int = 2 * _GB
    max_compression_ratio: int = 100
    compression_ratio_min_size: int = 10 * _MB
    root_timeout_s: int = 300
    check_timeout_s: int = 10
    memory_bytes: int = 2 * _GB
    # --- PRD FR-01 / FR-15 -------------------------------------------------
    max_files_per_scan: int = 10_000
    max_child_in_memory: int = 64 * _MB
    # --- 04_SECURITY SEC-10 sub-limits ---------------------------------------
    max_entry_size: int = 512 * _MB
    max_decode_layers: int = 8
    max_pdf_filter_chain: int = 5
    max_pdf_stream_output: int = 64 * _MB
    max_archive_entries_listed: int = 100_000
    max_entry_name_bytes: int = 4_096
    regex_window_bytes: int = 64 * 1024
    regex_line_bytes: int = 16 * 1024
    max_strings_per_artifact: int = 200_000
    max_string_chars: int = 4_096
    max_iocs_per_root: int = 10_000
    max_findings_per_root: int = 5_000
    max_parse_depth: int = 256
    max_ipc_message_bytes: int = 16 * _MB
    max_archive_passwords: int = 10
    # --- 05_ARCHITECTURE additions (ADR-07): per-artifact watchdog and resume -----
    artifact_timeout_s: int = 120
    max_worker_restarts: int = 3
    worker_as_multiplier_pct: int = 150
    worker_cpu_grace_s: int = 30

    @property
    def worker_as_bytes(self) -> int:
        """``RLIMIT_AS`` for the worker (memory x 1.5, SEC-02)."""
        return self.memory_bytes * self.worker_as_multiplier_pct // 100

    @property
    def worker_cpu_s(self) -> int:
        """``RLIMIT_CPU`` soft limit for the worker (root timeout + grace)."""
        return self.root_timeout_s + self.worker_cpu_grace_s

    def as_dict(self) -> dict[str, int]:
        """Return a JSON-safe dict for the report."""
        return {k: int(v) for k, v in asdict(self).items()}


class Budget:
    """Mutable per-root counters and deadline. Not thread-safe; one per worker.

    Args:
        limits: Effective limits.
        clock: Monotonic clock (injectable for tests).
    """

    __slots__ = ("_clock", "_deadline", "artifacts", "limits", "unpacked_bytes")

    def __init__(self, limits: Limits, clock: Callable[[], float] = time.monotonic) -> None:
        self.limits = limits
        self._clock = clock
        self._deadline = self._clock() + limits.root_timeout_s
        self.unpacked_bytes = 0
        self.artifacts = 0

    @property
    def remaining_s(self) -> float:
        """Seconds left until the root deadline (may be negative)."""
        return self._deadline - self._clock()

    def check(self) -> None:
        """Raise :class:`BudgetExceeded` if the root deadline has passed."""
        if self._clock() > self._deadline:
            raise BudgetExceeded(LimitName.ROOT_TIMEOUT, f"{self.limits.root_timeout_s}s")

    def consume(self, nbytes: int) -> None:
        """Account ``nbytes`` of produced (decompressed/decoded) data, then check time."""
        self.unpacked_bytes += nbytes
        if self.unpacked_bytes > self.limits.max_total_unpacked_bytes:
            raise BudgetExceeded(
                LimitName.TOTAL_UNPACKED_BYTES,
                f"{self.unpacked_bytes}>{self.limits.max_total_unpacked_bytes}",
            )
        self.check()

    def add_artifact(self) -> None:
        """Account one more artifact for this root."""
        self.artifacts += 1
        if self.artifacts > self.limits.max_artifacts_per_root:
            raise BudgetExceeded(
                LimitName.ARTIFACTS_PER_ROOT, f">{self.limits.max_artifacts_per_root}"
            )
