"""Harmless stub plugins for WP-1 pipeline/worker tests (imported inside spawned workers).

Container format (``CONT``): b"CONT" + repeated ``>H`` name length, name,
``>I`` data length, data. Behaviour markers in sample bytes:

* ``HANG-ANALYZE`` - text analyzer sleeps (L3 artifact watchdog, analyze phase)
* ``CRASH-ANALYZE`` - text analyzer kills the worker process (crash + resume)
* ``PARSE-FAIL`` - text analyzer raises (``skipped:parse_failed`` + parse error)
* entry name ``!hang`` - container extractor sleeps (watchdog, extract phase)
* ``SLEEPCHECK`` - TST-005 sleeps past the per-check timeout (L2, dirty worker)
* ``BOOM`` - TST-004 raises (``error``)
* ``EVIL`` - TST-001 hit; ``SPECIFIC-EVIL`` - TST-007 hit, suppresses TST-001
* ``CRIT`` - TST-008 escalates to critical with a reason
"""

from __future__ import annotations

import struct

MAGIC = b"CONT"


def make_container(entries: list[tuple[str, bytes]]) -> bytes:
    """Build a CONT container."""
    out = bytearray(MAGIC)
    for name, data in entries:
        raw = name.encode()
        out += struct.pack(">H", len(raw)) + raw + struct.pack(">I", len(data)) + data
    return bytes(out)


def parse_container(data: bytes) -> list[tuple[str, bytes]]:
    """Parse a CONT container (bounded by the data length)."""
    entries = []
    pos = len(MAGIC)
    while pos + 2 <= len(data):
        (nlen,) = struct.unpack_from(">H", data, pos)
        pos += 2
        name = data[pos : pos + nlen].decode("utf-8", "backslashreplace")
        pos += nlen
        if pos + 4 > len(data):
            break
        (dlen,) = struct.unpack_from(">I", data, pos)
        pos += 4
        entries.append((name, data[pos : pos + min(dlen, len(data) - pos)]))
        pos += dlen
    return entries
