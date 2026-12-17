"""Scripted spawn targets for supervisor protocol tests (no sample is read)."""

from __future__ import annotations

from multiprocessing.connection import Connection

from malscope.core.check import CheckMeta, CheckSpec
from malscope.core.enums import ScoreCategory, Severity
from malscope.core.serde import dumps, loads
from malscope.worker.protocol import PROTOCOL_VERSION, EventType, WorkerEvent, WorkerJob

SHA = "0" * 64


def _meta(cid: str) -> CheckMeta:
    return CheckMeta.from_spec(
        CheckSpec(
            id=cid,
            title="t",
            description="d",
            applies_to=("*",),
            default_severity=Severity.LOW,
            score_category=ScoreCategory.META,
            checklist_ref="1",
            recommendation="r",
        )
    )


def _send(conn: Connection, seq: int, type_: EventType, **kw: object) -> None:
    event = WorkerEvent(protocol=PROTOCOL_VERSION, type=type_, seq=seq, **kw)  # type: ignore[arg-type]
    conn.send_bytes(dumps(event).encode("ascii"))


def log_before_hello(conn: Connection, job_json: str) -> None:
    """SECBUG-13: start-up diagnostics precede HELLO."""
    del job_json
    _send(conn, 1, EventType.LOG, message="warning|plugin_import_failed: x.y: ImportError")
    _send(conn, 2, EventType.HELLO, check_catalog=(_meta("TST-001"),), root_sha256=SHA)
    _send(conn, 3, EventType.FINISHED, root_sha256=SHA)
    conn.close()


def catalog_changes(conn: Connection, job_json: str) -> None:
    """SECBUG-14: the restarted worker reports a shorter catalog."""
    job = loads(WorkerJob, job_json)
    ids = ("TST-001", "TST-002") if job.attempt <= 1 else ("TST-001",)
    _send(conn, 1, EventType.HELLO, check_catalog=tuple(_meta(i) for i in ids), root_sha256=SHA)
    if job.attempt <= 1:
        conn.close()  # crash without FINISHED -> resume
        return
    _send(conn, 2, EventType.FINISHED, root_sha256=SHA)
    conn.close()
