r"""GEN-017: Long encoded blob decodes to executable content (catalog 8.1).

What: in the text view, maximal runs of the base64 alphabet (>= 2048 chars),
hex runs (>= 1024 bytes) and decimal byte arrays (>= 512 items) are located.
The head of each blob (<= 128 KB of text) is decoded as pure data
(``base64.b64decode(validate=False)`` with padding / ``bytes.fromhex`` /
integer list), then once more through gzip/zlib when the magic says so
(bounded ``decompressobj(max_length=64 KB)``), and a single-byte XOR is undone
when the first two bytes are ``'MZ' ^ k``. The decoded head is sniffed for its
type. Decoded children produced by the extractor (``ctx.children`` with a
non-empty ``decode_chain``) are reported with their real type as well.
Blobs preceded by ``data:image/...;base64,`` are ignored.

Not counted (ANL-06): the container's own native encoding (RTF ``\objdata`` /
``\pict`` / ``\bin`` hex, owned by RTF-001/OFF-013/OFF-014), the string view
of binary containers (archives, disk images, images: compressed data is not a
"blob"), blobs that decode to unrecognised ``data`` and children produced by
format-native decoders (RTF objects, PDF stream filters; reported by RTF-001
and PDF-004).

Why: multi-layer delivery building block; executable decoded content makes the
intent explicit (CL 3.5, 4.5).

Severity: medium; high when the decoded type is executable or an archive.

FP: medium - data-URI images, certificates and fonts; such blobs stay medium.

Suppresses: GEN-016 (same encoded header evidence at the blob start).
"""

from __future__ import annotations

import base64
import binascii
import re
import zlib
from typing import Final

from malscope.checks.gen._base import ev, finish, hex_head
from malscope.checks.gen._magic import ARCHIVE_KINDS, EXEC_KINDS, is_exec_or_archive_type, sniff
from malscope.checks.gen._patterns import (
    B64_RUN,
    DATA_URI_PREFIX,
    DEC_RUN,
    ENCODED_PE,
    encoded_pe_value,
)
from malscope.checks.gen._text import Hit, TextIndex, hit_evidence, text_index
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import EvidenceForm, EvidenceKind, LocationKind, ScoreCategory, Severity
from malscope.core.filetypes import GROUPS, FileType
from malscope.core.modelkeys import TEXT
from malscope.core.models import Evidence

_HEAD_CHARS: Final = 128 * 1024
#: Binary containers whose string view is not searched (ANL-06).
_BINARY_CONTAINERS: Final = (
    GROUPS["archive"] | GROUPS["diskimage"] | {FileType.IMAGE, FileType.ONENOTE}
)
#: Extractors decoding a format's *native* encoding, not an obfuscation layer.
_NATIVE_DECODERS: Final = frozenset({"rtf_objects", "pdf_embedded", "pdf_streams"})
#: RTF destination right before a blob (no group boundary in between).
_RTF_NATIVE: Final = re.compile(r"\\(?:objdata|pict|bin\d*)\b[^{}]{0,4096}\Z")
_RTF_LOOKBACK: Final = 4096
_HEX: Final = re.compile(r"\A[0-9A-Fa-f]+\Z")
_WS: Final = re.compile(r"\s+")


def decode_head(kind: str, blob: str) -> bytes | None:
    """Decode the first ``_HEAD_CHARS`` of a blob; ``None`` on failure."""
    text = _WS.sub("", blob[:_HEAD_CHARS])
    try:
        if kind == "hex":
            return bytes.fromhex(text[: len(text) // 2 * 2])
        if kind == "dec":
            values = [int(x) for x in blob[:_HEAD_CHARS].replace(" ", "").split(",") if x.strip()]
            return bytes(v for v in values if v < 256)
        text = text.rstrip("=")
        usable = len(text) // 4 * 4
        return base64.b64decode(text[:usable], validate=False)
    except (ValueError, binascii.Error):
        return None


def unwrap(data: bytes) -> tuple[bytes, tuple[str, ...]]:
    """Undo one gzip/zlib layer and a leading single-byte XOR (pure data transforms)."""
    chain: list[str] = []
    kind = sniff(data[:16])
    if kind in ("gzip", "zlib"):
        wbits = 31 if kind == "gzip" else 15
        try:
            data = zlib.decompressobj(wbits).decompress(data, 64 * 1024)
            chain.append(kind)
        except zlib.error:
            return data, tuple(chain)
    if len(data) >= 2 and data[:2] != b"MZ":
        k = data[0] ^ 0x4D
        if k and data[1] ^ k == 0x5A:
            data = bytes(b ^ k for b in data[:4096])
            chain.append(f"xor:0x{k:02x}")
    return data, tuple(chain)


def in_rtf_native_group(text: str, pos: int) -> bool:
    r"""True if ``pos`` lies in an RTF ``\objdata``/``\pict``/``\bin`` destination."""
    return _RTF_NATIVE.search(text, max(0, pos - _RTF_LOOKBACK), pos) is not None


def _blobs(
    idx: TextIndex, ctx: CheckContext, min_b64: int, min_hex: int, min_dec: int
) -> list[tuple[str, Hit]]:
    found: list[tuple[str, Hit]] = []
    if ctx.real_type in _BINARY_CONTAINERS:
        return found
    rtf = ctx.real_type is FileType.RTF
    for pos, value in B64_RUN.finditer(idx.text, ctx.budget, window=8 << 20):
        if rtf and in_rtf_native_group(idx.text, pos):
            continue
        compact = len(value) - value.count("\n") - value.count("\r")
        if compact < min_b64 and not (compact >= 2 * min_hex and _HEX.match(_WS.sub("", value))):
            continue
        if DATA_URI_PREFIX.search(idx.text, max(0, pos - 64), pos):
            continue
        kind = "hex" if _HEX.match(_WS.sub("", value[:_HEAD_CHARS])) else "b64"
        if kind == "hex" and compact < 2 * min_hex:
            continue
        found.append((kind, Hit(B64_RUN.id, value, pos, pos + len(value))))
    for pos, value in DEC_RUN.finditer(idx.text, ctx.budget, window=8 << 20):
        if value.count(",") + 1 >= min_dec:
            found.append(("dec", Hit(DEC_RUN.id, value, pos, pos + len(value))))
    return found


def _aligned_gen016(idx: TextIndex, hit: Hit, ctx: CheckContext) -> list[Evidence]:
    """Evidence identical to GEN-016's for encoded headers at the blob start."""
    head = hit.value[:256]
    out = []
    for label, pat in ENCODED_PE:
        m = pat.search(head)
        if m is not None and m.start() < 8:
            sub = Hit(pat.id, m.group(0), hit.pos + m.start(), hit.pos + m.end())
            out.append(hit_evidence(idx, sub, ctx, value=encoded_pe_value(label, m.group(0))))
            break
    return out


#: Title of a non-escalated hit (ANL-22: title and evidence must agree).
MEDIUM_TITLE: Final = "Long encoded blob decoded"


@check(
    id="GEN-017",
    title="Long encoded blob decodes to executable content",
    description=(
        "A long base64, hex or decimal blob decodes (optionally after gzip/zlib or "
        "single-byte XOR) to recognisable content; executable results indicate layered "
        "delivery (CL 3.5, 4.5)."
    ),
    recommendation="Analyse the decoded child artifact; follow the decode chain in the report.",
    applies_to=("*",),
    default_severity=Severity.MEDIUM,
    score_category=ScoreCategory.CAPABILITY,
    rule_ref="11.3/capability/layered_obfuscation",
    dedup_key="embedded_pe",
    suppresses=("GEN-016",),
    attack=("T1027", "T1140"),
    models=(TEXT,),
    checklist_ref="3.5, 4.5",
    params={"min_base64_chars": 2048, "min_hex_bytes": 1024, "min_decimal_items": 512},
)
def gen_decoded_blob(ctx: CheckContext) -> CheckOutcome:
    """Decode long blobs (head only) and extractor children; report decoded types."""
    idx = text_index(ctx.model(TEXT))
    evidence: list[Evidence] = []
    escalate = False
    blobs = _blobs(
        idx,
        ctx,
        ctx.param("min_base64_chars", 2048),
        ctx.param("min_hex_bytes", 1024),
        ctx.param("min_decimal_items", 512),
    )
    for kind, hit in blobs:
        raw = decode_head(kind, hit.value)
        if not raw or len(raw) < 64:
            continue
        data, chain = unwrap(raw)
        detected = sniff(data[:4096]) or "data"
        if detected == "data":
            continue  # unrecognised bytes: noise, not a payload (ANL-06)
        raises = detected in EXEC_KINDS or detected in ARCHIVE_KINDS
        escalate |= raises
        offset, loc, line, origin = idx.locate(hit.pos)
        evidence.append(
            ev(
                EvidenceForm.CHILD,
                f"{kind} blob ({len(hit.value)} chars) decodes via "
                f"{'+'.join((kind, *chain))} to {detected}",
                kind=EvidenceKind.DECODED_STRING,
                offset=offset,
                loc=loc,
                line=line,
                path=origin,
                length=len(hit.value),
                hex_preview=hex_head(data),
                raises=raises,
            )
        )
        evidence.extend(_aligned_gen016(idx, hit, ctx))
    for child in ctx.children:
        if not child.extraction.decode_chain or child.extraction.extractor in _NATIVE_DECODERS:
            continue
        raises = is_exec_or_archive_type(child.real_type)
        escalate |= raises
        evidence.append(
            ev(
                EvidenceForm.CHILD,
                f"decoded child {child.sha256} type={child.real_type.value} "
                f"chain={'+'.join(child.extraction.decode_chain)}",
                kind=EvidenceKind.DECODED_STRING,
                offset=child.extraction.location.offset,
                loc=LocationKind.DECODED_BLOB,
                raises=raises,
            )
        )
    return finish(
        evidence,
        severity=Severity.HIGH if escalate else None,
        reason="decoded content is executable or an archive" if escalate else None,
        # ANL-22: the base title must not claim "executable" for image/text results.
        title=None if escalate else MEDIUM_TITLE,
    )
