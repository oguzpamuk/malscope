"""SCR-010: Embedded base64 / hex / gzip blob inside a script (catalog 8.12).

What/why: a long literal (base64 >= 200 chars or hex >= 100 bytes) within
500 characters of a decode call (``FromBase64String``, ``atob``,
``base64_decode``, ``b64decode``, ``certutil -decode``, ``FromHex``) carries a
layered payload. The blob is decoded (pure transform, <= 1 Mi chars) to
classify the result; the pipeline also emits it as a child. Script-specific,
lower-threshold variant of GEN-017.

Severity: low; medium when the blob decodes (text script or binary); high
when the decoded content is executable (``MZ``/ELF/LNK magic, or a decoded
child whose real type is in ``EXEC_TYPES``).

FP: medium - embedded icons and certificates.
"""

from __future__ import annotations

import re

from malscope.checks.scr import _common as cm
from malscope.checks.scr import _patterns as pt
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import ScoreCategory, Severity
from malscope.core.filetypes import EXEC_TYPES
from malscope.core.modelkeys import SCRIPT
from malscope.core.models import Evidence

_NEAR = 500


def _near_decode_call(text: str, m: re.Match[str]) -> bool:
    before = text[max(0, m.start() - _NEAR) : m.start()]
    after = text[m.end() : m.end() + _NEAR]
    return bool(pt.DECODE_CALL.search(before) or pt.DECODE_CALL.search(after))


_GRADE = {"pe": 2, "elf": 2, "lnk": 2, "undecodable": 0}


def _scan_blobs(ctx: CheckContext, text: str) -> tuple[list[Evidence], int]:
    """Return blob evidence and the grade (0 undecodable, 1 decodes, 2 executable)."""
    evidence: list[Evidence] = []
    grade = 0
    spans: list[tuple[int, int]] = []
    for pid, regex, decoder in (
        ("SCR_BLOB_HEX", pt.HEX_BLOB, cm.try_hex),
        ("SCR_BLOB_B64", pt.B64_BLOB, cm.try_b64),
    ):
        for n, m in enumerate(regex.finditer(text)):
            ctx.budget.check()
            if n >= cm.MAX_HITS_PER_PATTERN or len(evidence) >= 18:
                break
            if any(a <= m.start() < b for a, b in spans) or not _near_decode_call(text, m):
                continue
            spans.append((m.start(), m.end()))
            data = decoder(m.group(0))
            cls = cm.magic_class(data) if data else "undecodable"
            g = _GRADE.get(cls, 1)
            grade = max(grade, g)
            if cls == "gzip" and pt.COMPRESSION_HINT.search(text):
                cls = "gzip (decompression call present)"
            value = f"{m.group(0)[:64]}... ({len(m.group(0))} chars) decoded={cls}"
            evidence.append(
                cm.match_evidence(ctx, cm.Match(pid, value, m.start()), text, raises=g > 0)
            )
    return evidence, grade


@check(
    id="SCR-010",
    slug="SCR.OBFUSCATION.EMBEDDED_BLOB",
    title="Embedded base64/hex/gzip blob in script",
    description=(
        "A long base64 or hex literal sits next to a decode call. Escalated when it decodes, "
        "and to high when the decoded content is executable. CL 4.5."
    ),
    recommendation="Review the decoded child artifact; it usually is the next stage.",
    applies_to=("script_group",),
    default_severity=Severity.LOW,
    score_category=ScoreCategory.CAPABILITY,
    rule_ref="11.3/capability/layered_obfuscation",
    dedup_key="obfuscation",
    suppresses=("GEN-017", "GEN-016"),
    attack=("T1027", "T1140"),
    models=(SCRIPT,),
    checklist_ref="4.5",
)
def scr_embedded_blob(ctx: CheckContext) -> CheckOutcome:
    """Find blobs near decode calls, decode them and grade by content class."""
    raw, _ = cm.script_texts(ctx)
    text = cm.bounded(raw)
    evidence, grade = _scan_blobs(ctx, text)
    best = (Severity.LOW, Severity.MEDIUM, Severity.HIGH)[grade]
    if not evidence:
        return CheckOutcome.passed(patterns_evaluated=3)
    for child in cm.decoded_children(ctx):
        exec_child = child.real_type in EXEC_TYPES
        if exec_child:
            best = Severity.HIGH
        elif best is Severity.LOW:
            best = Severity.MEDIUM
        evidence.append(cm.child_evidence(child, raises=True))
    reasons = {
        Severity.MEDIUM: "blob decodes to a script or binary",
        Severity.HIGH: "decoded content is executable",
    }
    return cm.outcome(
        evidence,
        default=Severity.LOW,
        severity=best,
        reason=reasons.get(best),
        patterns_evaluated=3,
    )
