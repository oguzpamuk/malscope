"""Misbehaving worker entry points (IPC contract violations, TB2)."""

from __future__ import annotations

from multiprocessing.connection import Connection

from malscope.core.serde import dumps
from malscope.worker.protocol import PROTOCOL_VERSION, EventType, WorkerEvent


def garbage(conn: Connection, job_json: str) -> None:
    """Send non-JSON bytes (e.g. a pickle-looking payload)."""
    conn.send_bytes(b"\x80\x04\x95cos\nsystem\n")


def oversized(conn: Connection, job_json: str) -> None:
    """Send a message above max_ipc_message_bytes."""
    conn.send_bytes(b"{" + b" " * 3_000_000 + b"}")


def no_hello(conn: Connection, job_json: str) -> None:
    """Skip HELLO."""
    ev = WorkerEvent(protocol=PROTOCOL_VERSION, type=EventType.FINISHED, seq=1)
    conn.send_bytes(dumps(ev).encode())


def unknown_key(conn: Connection, job_json: str) -> None:
    """Valid JSON with an unknown key (strict decode must reject it)."""
    conn.send_bytes(b'{"protocol":"malscope.ipc/1","type":"hello","seq":1,"evil":1}')
