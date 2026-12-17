"""Hash stage (chunked MD5/SHA1/SHA256; SHA256 is the artifact identity, FR-03)."""

from __future__ import annotations

import hashlib
from typing import Final

from malscope.core.context import ByteView
from malscope.core.models import Hashes
from malscope.safety.limits import Budget

__all__ = ["CHUNK_SIZE", "compute_hashes", "sha256_hex"]

CHUNK_SIZE: Final = 1024 * 1024


def compute_hashes(view: ByteView, budget: Budget | None = None) -> Hashes:
    """Return MD5/SHA1/SHA256 of ``view`` (MD5/SHA1 are IOCs only, not security).

    ``ssdeep``/``tlsh`` stay ``None``: they are optional extras not shipped in MVP.
    ``budget.check()`` runs once per 1 MiB chunk (SEC-03 L1).
    """
    sha256 = hashlib.sha256()
    md5 = hashlib.md5(usedforsecurity=False)
    sha1 = hashlib.sha1(usedforsecurity=False)
    for offset in range(0, view.size, CHUNK_SIZE):
        if budget is not None:
            budget.check()
        chunk = view.read(offset, CHUNK_SIZE)
        sha256.update(chunk)
        md5.update(chunk)
        sha1.update(chunk)
    return Hashes(sha256=sha256.hexdigest(), md5=md5.hexdigest(), sha1=sha1.hexdigest())


def sha256_hex(data: bytes) -> str:
    """SHA256 of a small in-memory buffer."""
    return hashlib.sha256(data).hexdigest()
