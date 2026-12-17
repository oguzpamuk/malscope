r"""``text`` analyzer: shared text view for STR/SCR/HTM checks (CAT 6.4).

* Text-like types: BOM/heuristic decoded full text (<= 32 MB).
* OOXML/JAR/APK: decompressed XML/rels/manifest parts (part name = origin)
  plus strings of binary parts.
* PDF: raw strings plus decoded Flate/ASCIIHex/ASCII85 streams.
* Everything else: ASCII ``[\\x20-\\x7e]{6,}`` and UTF-16LE strings with
  offsets (<= 200 000 strings, <= 4096 chars each).
"""

from __future__ import annotations

import re
from collections.abc import Iterator

from malscope.analyzers._common import parse_guard
from malscope.analyzers._register import register
from malscope.analyzers.base import AnalyzerInput, AnalyzerSpec
from malscope.core.context import ByteView
from malscope.core.enums import LimitName
from malscope.core.errors import BudgetExceeded
from malscope.core.filetypes import ALL_TYPES, GROUPS, FileType
from malscope.core.modelkeys import TEXT
from malscope.core.parsed import TextString, TextView
from malscope.safety.limits import Budget, Limits

__all__ = ["analyze_text", "decode_full_text", "extract_strings", "is_text_type"]

_MAX_TEXT = 32 * 1024 * 1024
_WINDOW = 4 * 1024 * 1024
_ASCII = re.compile(rb"[\x20-\x7e\t]{6,4096}")
_UTF16 = re.compile(rb"(?:[\x20-\x7e]\x00){6,4096}")
_TEXT_TYPES = (
    GROUPS["script_group"]
    | GROUPS["markup"]
    | GROUPS["winshortcut"]
    | {FileType.TEXT, FileType.EML, FileType.HTA, FileType.VBA_SOURCE, FileType.RTF}
)
_ZIP_TEXT_EXT = (".xml", ".rels", ".vml", ".txt", ".mf", ".json", ".html", ".htm", ".js")


def is_text_type(ftype: FileType) -> bool:
    """True if the type's text view is its decoded full text."""
    return ftype in _TEXT_TYPES


def _scan(
    data: ByteView, pattern: re.Pattern[bytes], enc: str, budget: Budget, limits: Limits, cap: int
) -> Iterator[TextString]:
    last_end = 0
    emitted = 0
    overlap = limits.max_string_chars * 2 + 16
    for pos in range(0, data.size, _WINDOW):
        budget.check()
        chunk = data.read(pos, _WINDOW + overlap)
        for m in pattern.finditer(chunk):
            start = pos + m.start()
            if m.start() >= _WINDOW:
                break
            if start < last_end:
                continue
            last_end = pos + m.end()
            raw = m.group()
            value = raw.decode("utf-16-le", "replace") if enc == "utf16le" else raw.decode("ascii")
            yield TextString(value[: limits.max_string_chars], start, enc)
            emitted += 1
            if emitted >= cap:
                return


def extract_strings(
    data: ByteView, budget: Budget, limits: Limits
) -> tuple[tuple[TextString, ...], bool]:
    """ASCII + UTF-16LE strings sorted by offset; ``truncated`` if a cap was hit."""
    cap = limits.max_strings_per_artifact
    out = list(_scan(data, _ASCII, "ascii", budget, limits, cap))
    out += list(_scan(data, _UTF16, "utf16le", budget, limits, cap))
    out.sort(key=lambda s: (s.offset, s.encoding))
    truncated = len(out) > cap
    return tuple(out[:cap]), truncated


def decode_full_text(data: ByteView) -> tuple[str, str, bool]:
    """Decode up to 32 MB by BOM / UTF-16 heuristic / UTF-8 / cp1252 fallback."""
    raw = data.read(0, _MAX_TEXT)
    truncated = data.size > _MAX_TEXT
    for bom, enc in (
        (b"\xef\xbb\xbf", "utf-8"),
        (b"\xff\xfe", "utf-16-le"),
        (b"\xfe\xff", "utf-16-be"),
    ):
        if raw.startswith(bom):
            return raw[len(bom) :].decode(enc, "replace"), enc, truncated
    if len(raw) >= 4 and raw[1] == 0 and raw[3] == 0 and raw[0] != 0:
        return raw.decode("utf-16-le", "replace"), "utf-16-le", truncated
    text = raw.decode("utf-8", "replace")
    if text.count("�") > len(text) // 50:
        return raw.decode("cp1252", "replace"), "cp1252", truncated
    return text, "utf-8", truncated


def _zip_text(inp: AnalyzerInput) -> TextView:
    import io
    import zipfile

    from malscope.analyzers._zipdir import read_zip_directory
    from malscope.safety.bounded_io import stream_zip_entry

    zd = read_zip_directory(inp.data.buffer(), max_entries=inp.limits.max_archive_entries_listed)
    if zd.truncated:
        raise ValueError("too many entries")
    parts: list[str] = []
    strings: list[TextString] = []
    total = 0
    truncated = False
    with zipfile.ZipFile(io.BytesIO(inp.data.buffer())) as zf:
        for info in zf.infolist():
            if (
                info.is_dir()
                or info.flag_bits & 1
                or not info.filename.lower().endswith(_ZIP_TEXT_EXT)
            ):
                continue
            if total >= _MAX_TEXT:
                truncated = True
                break
            try:
                raw = b"".join(
                    stream_zip_entry(zf, info, inp.budget, inp.limits, max_out=_MAX_TEXT - total)
                )
            except BudgetExceeded as exc:
                if exc.limit in (LimitName.TOTAL_UNPACKED_BYTES, LimitName.ROOT_TIMEOUT):
                    raise
                truncated = True
                continue
            total += len(raw)
            text = raw.decode("utf-8", "replace")
            parts.append(f"=== {info.filename} ===\n{text}")
            strings.append(
                TextString(
                    text[: inp.limits.max_string_chars],
                    info.header_offset,
                    "decoded",
                    info.filename,
                )
            )
    return TextView("\n".join(parts), tuple(strings), "utf-8", truncated)


#: Minimum printable run kept from binary PDF streams (fonts, images); shorter
#: islands are random glyph/pixel bytes (e.g. ``{3.nB`` read as a domain).
_BINARY_MIN_RUN = re.compile(rb"[\x20-\x7e\t]{8,}")


def printable_runs(data: bytes) -> bytes:
    """Blank everything but printable runs of 8+ bytes; offsets are preserved."""
    out = bytearray(b"\n" * len(data))
    for m in _BINARY_MIN_RUN.finditer(data):
        out[m.start() : m.end()] = m.group()
    return bytes(out)


def _pdf_text(inp: AnalyzerInput) -> TextView:
    from malscope.analyzers.pdf import iter_decoded_streams

    raw, truncated = extract_strings(inp.data, inp.budget, inp.limits)
    strings = list(raw)
    texts = [s.value for s in raw]
    for obj_id, decoded, binary in iter_decoded_streams(inp.data, inp.budget, inp.limits):
        chunk = decoded[: inp.limits.max_string_chars * 16]
        text = (printable_runs(chunk) if binary else chunk).decode("latin-1")
        texts.append(text)
        strings.append(
            TextString(text[: inp.limits.max_string_chars], 0, "decoded", f"obj:{obj_id}")
        )
        if sum(len(t) for t in texts) > _MAX_TEXT:
            truncated = True
            break
    return TextView("\n".join(texts)[:_MAX_TEXT], tuple(strings), "latin-1", truncated)


def analyze_text(inp: AnalyzerInput) -> TextView:
    """Produce the :class:`TextView` for any artifact type."""
    ftype = inp.artifact.real_type
    with parse_guard("text"):
        if is_text_type(ftype):
            text, enc, truncated = decode_full_text(inp.data)
            return TextView(text, (), enc, truncated)
        if ftype in (FileType.OOXML, FileType.JAR, FileType.APK):
            try:
                return _zip_text(inp)
            except (ValueError, OSError):
                pass  # fall back to raw strings
        if ftype is FileType.PDF:
            return _pdf_text(inp)
        strings, truncated = extract_strings(inp.data, inp.budget, inp.limits)
        text = "\n".join(s.value for s in strings)
        if len(text) > _MAX_TEXT:
            text, truncated = text[:_MAX_TEXT], True
        return TextView(
            text, strings, "ascii", truncated or inp.data.size > inp.limits.max_root_size
        )


register("text", AnalyzerSpec(key=TEXT, applies_to=ALL_TYPES, fn=analyze_text))
