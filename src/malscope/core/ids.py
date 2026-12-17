"""Identifier formats (ADR-01) and deterministic id generators."""

from __future__ import annotations

import re
from typing import Final

__all__ = [
    "ARTIFACT_ID_RE",
    "CHECK_ID_RE",
    "CHECK_SLUG_RE",
    "FINDING_ID_RE",
    "NODE_ID_RE",
    "SHA256_RE",
    "artifact_id",
    "check_family",
    "finding_id",
    "node_id",
]

#: Short catalog id, e.g. ``PE-005``, ``GEN-020``, ``CMB-003`` (ADR-01).
CHECK_ID_RE: Final = re.compile(r"\A[A-Z]{2,4}-\d{3}\Z")
#: Optional readable alias, e.g. ``PE.SECTION.RWX`` (ADR-01).
CHECK_SLUG_RE: Final = re.compile(r"\A[A-Z][A-Z0-9]*(?:\.[A-Z0-9_]+){1,4}\Z")
FINDING_ID_RE: Final = re.compile(r"\AF-\d{4,6}\Z")
ARTIFACT_ID_RE: Final = re.compile(r"\AA-\d{4,6}\Z")
NODE_ID_RE: Final = re.compile(r"\AN-\d{4,6}\Z")
SHA256_RE: Final = re.compile(r"\A[0-9a-f]{64}\Z")


def finding_id(index: int) -> str:
    """Return the report-stable finding id for a 1-based ``index`` (``F-0001``)."""
    if index < 1:
        raise ValueError("finding index is 1-based")
    return f"F-{index:04d}"


def artifact_id(index: int) -> str:
    """Return the artifact id for a 1-based BFS ``index`` (``A-0001`` is the root)."""
    if index < 1:
        raise ValueError("artifact index is 1-based")
    return f"A-{index:04d}"


def node_id(index: int) -> str:
    """Return the artifact-tree node id for a 1-based ``index`` (``N-0001``)."""
    if index < 1:
        raise ValueError("node index is 1-based")
    return f"N-{index:04d}"


def check_family(check_id: str) -> str:
    """Return the family prefix of a check id (``PE-005`` -> ``PE``)."""
    if not CHECK_ID_RE.match(check_id):
        raise ValueError(f"invalid check id: {check_id!r}")
    return check_id.split("-", 1)[0]
