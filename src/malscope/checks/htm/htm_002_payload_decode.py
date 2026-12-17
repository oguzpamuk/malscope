"""HTM-002: Embedded payload decode (base64 / hex / XOR / AES hint) (catalog 8.14).

What/why: >= 10 KB string literals (JS strings, non-image ``data:`` URIs,
hidden element content) are decoded as base64/hex (pure transform); the
pipeline emits the result as a child (single-byte XOR is attempted by the
extractor when a ``^ 0x??`` key is visible). AES traces (``CryptoJS.AES.
decrypt``, ``crypto.subtle.decrypt``) are reported; AES is never decrypted.

Severity: medium; high when the decoded result is in ``EXEC_TYPES`` or is an
archive/disk image (magic or decoded child type).

FP: medium - embedded fonts and images.
"""

from __future__ import annotations

from malscope.checks.htm import _common as hc
from malscope.checks.htm import _patterns as pt
from malscope.checks.scr import _common as cm
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import ScoreCategory, Severity
from malscope.core.filetypes import EXEC_TYPES
from malscope.core.models import Evidence

_BAD = cm.EXEC_MAGIC_CLASSES | cm.ARCHIVE_MAGIC_CLASSES


@check(
    id="HTM-002",
    slug="HTM.SMUGGLING.PAYLOAD_DECODE",
    title="Embedded payload decoded from page literal",
    description=(
        "A large literal in the page decodes (base64/hex/XOR) to a payload, or AES decryption "
        "of embedded data is prepared. Escalated when the payload is executable or a "
        "container. CL 4.21."
    ),
    recommendation="Analyse the decoded child; for AES look for the literal key in the page.",
    applies_to=("html", "svg", "html_script"),
    default_severity=Severity.MEDIUM,
    score_category=ScoreCategory.CAPABILITY,
    rule_ref="11.3/capability/layered_obfuscation",
    dedup_key="smuggling",
    suppresses=("GEN-017", "SCR-010"),
    attack=("T1027.006", "T1140"),
    checklist_ref="4.21",
)
def htm_payload_decode(ctx: CheckContext) -> CheckOutcome:
    """Decode large literals; report AES hints and decoded children."""
    text = hc.page_text(ctx)
    evidence: list[Evidence] = []
    bad = False
    for pid, regex, dec in (
        ("HTM_DEC_HEX", pt.HEX_LITERAL, cm.try_hex),
        ("HTM_DEC_B64", pt.B64_LITERAL, cm.try_b64),
    ):
        for n, m in enumerate(regex.finditer(text)):
            ctx.budget.check()
            if n >= 5:
                break
            data = dec(m.group(0))
            if data is None:
                continue
            cls = cm.magic_class(data)
            hit_bad = cls in _BAD
            bad |= hit_bad
            evidence.append(
                cm.match_evidence(
                    ctx,
                    cm.Match(
                        pid,
                        f"{m.group(0)[:48]}... ({len(m.group(0))} chars) decoded={cls}",
                        m.start(),
                    ),
                    text,
                    location_kind=hc.LOC,
                    raises=hit_bad,
                )
            )
        if evidence:
            break
    aes = cm.find_all(ctx, pt.AES_HINTS, text, max_hits=2)
    if aes and (pt.B64_LITERAL.search(text) or pt.HEX_LITERAL.search(text)):
        evidence += [cm.match_evidence(ctx, m, text, location_kind=hc.LOC) for m in aes]
    for child in cm.decoded_children(ctx):
        cb = child.real_type in EXEC_TYPES | cm.CONTAINER_TYPES
        bad |= cb
        evidence.append(cm.child_evidence(child, raises=cb))
    return cm.outcome(
        evidence,
        default=Severity.MEDIUM,
        severity=Severity.HIGH if bad else None,
        reason="decoded payload is executable or an archive" if bad else None,
        patterns_evaluated=4,
    )
