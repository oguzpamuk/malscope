"""GEN-018: PE hidden with single-byte XOR (catalog 8.1).

What: known-plaintext search for the DOS stub ``This program cannot be run in
DOS mode`` under every key k in 1..255. Instead of 255 ``find`` passes the
check searches the XOR-invariant *difference* sequence ``p[i] ^ p[i+1]`` once
per window (computed with big-integer XOR in C), then derives ``k`` from the
first byte and verifies ``'MZ' ^ k`` 0x4E bytes earlier. Key 0 (plain stub) is
ignored. Evidence: header offset and ``xor:0xKK``; the extractor carves the child.

Why: an XOR-ed embedded PE practically never occurs in legitimate files (CL 4.27).

Severity: high.

FP: low.
"""

from __future__ import annotations

from itertools import pairwise
from typing import Final

from malscope.checks.gen._base import SCAN_WINDOW, ev, finish
from malscope.checks.gen._magic import DOS_STUB
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import EvidenceForm, LocationKind, ScoreCategory, Severity
from malscope.core.models import Evidence

_DIFF: Final = bytes(a ^ b for a, b in pairwise(DOS_STUB))
_STUB_TO_MZ: Final = 0x4E


def _diff(chunk: bytes) -> bytes:
    n = len(chunk) - 1
    if n <= 0:
        return b""
    a = int.from_bytes(chunk[:-1], "little")
    b = int.from_bytes(chunk[1:], "little")
    return (a ^ b).to_bytes(n, "little")


def find_xor_stubs(ctx: CheckContext, max_hits: int = 32) -> list[tuple[int, int]]:
    """Return ``(stub_offset, key)`` pairs for XOR-ed DOS stubs (key != 0)."""
    hits: list[tuple[int, int]] = []
    overlap = len(DOS_STUB)
    pos = 0
    size = ctx.data.size
    while pos < size and len(hits) < max_hits:
        ctx.budget.check()
        chunk = ctx.data.read(pos, SCAN_WINDOW + overlap)
        limit = min(SCAN_WINDOW, len(chunk))
        diff = _diff(chunk)
        idx = diff.find(_DIFF)
        while 0 <= idx < limit and len(hits) < max_hits:
            key = chunk[idx] ^ DOS_STUB[0]
            if key:
                hits.append((pos + idx, key))
            idx = diff.find(_DIFF, idx + 1)
        pos += limit
    return hits


@check(
    id="GEN-018",
    title="PE hidden with single-byte XOR",
    description=(
        "A DOS stub encoded with a single-byte XOR key was found together with an "
        "XOR-ed MZ header, i.e. an obfuscated embedded executable (CL 4.27)."
    ),
    recommendation="Decode the region with the reported key and analyse the resulting PE.",
    applies_to=("pe_group", "ole_office", "rtf", "pdf", "unknown", "image"),
    default_severity=Severity.HIGH,
    score_category=ScoreCategory.CAPABILITY,
    dedup_key="embedded_pe",
    attack=("T1027.013",),
    checklist_ref="4.27",
)
def gen_xor_pe(ctx: CheckContext) -> CheckOutcome:
    """Hit on XOR-ed DOS stubs whose ``MZ ^ k`` header verifies."""
    evidence: list[Evidence] = []
    for stub, key in find_xor_stubs(ctx):
        header = stub - _STUB_TO_MZ
        mz = ctx.data.read(header, 2) if header >= 0 else b""
        if len(mz) != 2 or mz[0] ^ key != 0x4D or mz[1] ^ key != 0x5A:
            continue
        evidence.append(
            ev(
                EvidenceForm.BYTES,
                f"xor:0x{key:02x} PE header at offset 0x{header:x}",
                offset=header,
                loc=LocationKind.OFFSET,
            )
        )
    return finish(evidence)
