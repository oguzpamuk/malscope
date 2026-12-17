"""Spawn target of the analysis worker (trampoline).

The supervisor (orchestrator side) references only this module, so the
orchestrator never imports sample-touching code, not even transitively
(RV-01, import-linter). The real worker is resolved through
``core.registry.load_attribute`` inside the child process.
"""

from __future__ import annotations

from multiprocessing.connection import Connection
from typing import Final

from malscope._bootstrap import harden_sys_path as _bootstrap_harden
from malscope.core.registry import load_attribute

__all__ = ["WORKER_MAIN", "harden_sys_path", "worker_entry"]

#: ``module:attr`` of the worker main function.
WORKER_MAIN: Final = ("malscope.worker.process", "worker_main")


def harden_sys_path() -> tuple[str, ...]:
    """Remove ``''``, ``.`` and the CWD from ``sys.path`` (SEC-32, ST-53).

    Called first in the worker; the CLI does the same at start-up
    (:mod:`malscope._bootstrap`, SECBUG-05).

    Returns:
        The removed entries.
    """
    return _bootstrap_harden()


def worker_entry(conn: Connection, job_json: str) -> None:
    """Child-process entry point: load and run the worker main."""
    harden_sys_path()
    main = load_attribute(*WORKER_MAIN)
    if not callable(main):  # pragma: no cover - static constant
        raise TypeError("worker main is not callable")
    main(conn, job_json)
