"""Binary/document extractors (pe_resources, pe_overlay, trailing, pdf_streams, pdf_embedded).

``pdf_streams`` emits ``pdf_js`` and ``/Launch`` ``cmdline`` children.

Children are slices of the artifact (``ByteView.read`` with clamped length).
"""

from __future__ import annotations

import re
import zlib
from collections.abc import Iterator

from malscope.analyzers._zipdir import read_zip_directory
from malscope.analyzers.pdf import (
    _filters,
    _literal,
    _norm_dict,
    _text_of,
    decode_stream,
    scan_objects,
)
from malscope.core.enums import LocationKind
from malscope.core.errors import BudgetExceeded, ModelUnavailable, ParseFailed
from malscope.core.filetypes import GROUPS, FileType
from malscope.core.modelkeys import LNK, PDF, PE
from malscope.core.models import LimitEvent
from malscope.extractors._base import child, limit_event, parse_issue, register_extractor
from malscope.extractors.base import ChildCandidate, ExtractInput, ExtractionIssue
from malscope.extractors.decoders import KNOWN_MAGICS

__all__ = [
    "extract_pdf_embedded",
    "extract_pdf_streams",
    "extract_pe_overlay",
    "extract_pe_resources",
    "extract_trailing",
    "format_end",
]

_V = "1.0.0"
Out = Iterator[ChildCandidate | LimitEvent | ExtractionIssue]
_RES_MIN = 32 * 1024
_RES_ENTROPY = 7.5
_OVERLAY_MIN = 64
_TRAILING_MIN = 16
_IMAGE_SKIP = (
    "RT_ICON",
    "RT_GROUP_ICON",
    "RT_BITMAP",
    "RT_CURSOR",
    "RT_GROUP_CURSOR",
    "RT_VERSION",
    "RT_MANIFEST",
)


def extract_pe_resources(inp: ExtractInput) -> Out:
    """Resources that start with a known magic or are large and high-entropy (PE-024)."""
    try:
        pe = inp.models.get(PE)
    except ModelUnavailable:
        return
    for r in pe.resources:
        head = inp.data.read(r.offset, 8)
        magic = any(head.startswith(m) for m in KNOWN_MAGICS)
        blob = r.size >= _RES_MIN and r.entropy >= _RES_ENTROPY and r.type_name not in _IMAGE_SKIP
        if not (magic or blob):
            continue
        data = inp.data.read(r.offset, min(r.size, inp.limits.max_child_in_memory))
        rid = f"{r.type_name}/{r.name}/{r.language}"
        yield child(
            "pe_resources",
            _V,
            LocationKind.PE_RESOURCE,
            data,
            offset=r.offset,
            resource_id=rid,
            path=rid,
            budget=inp.budget,
        )


def extract_pe_overlay(inp: ExtractInput) -> Out:
    """Overlay bytes excluding the Authenticode certificate table (PE-026)."""
    try:
        pe = inp.models.get(PE)
    except ModelUnavailable:
        return
    if pe.overlay_offset is None:
        return
    start, end = pe.overlay_offset, inp.data.size
    if pe.security_dir_offset is not None and pe.security_dir_size:
        cert_start, cert_end = pe.security_dir_offset, pe.security_dir_offset + pe.security_dir_size
        if cert_start <= start:
            start = max(start, cert_end)
        elif cert_start < end:
            end = cert_start
    if end - start >= _OVERLAY_MIN:
        data = inp.data.read(start, min(end - start, inp.limits.max_child_in_memory))
        yield child(
            "pe_overlay", _V, LocationKind.PE_OVERLAY, data, offset=start, budget=inp.budget
        )


def _png_end(raw: bytes) -> int | None:
    pos = raw.rfind(b"IEND")
    return pos + 8 if pos >= 4 else None


def format_end(ftype: FileType, inp: ExtractInput) -> int | None:  # noqa: C901 - per-format table
    """Offset where the format's own data ends (GEN-008), or ``None`` if unknown."""
    if ftype is FileType.IMAGE:
        raw = inp.data.read(0, inp.data.size)
        if raw.startswith(b"\x89PNG"):
            return _png_end(raw)
        if raw.startswith(b"\xff\xd8"):
            pos = raw.rfind(b"\xff\xd9")
            return pos + 2 if pos > 0 else None
        return None
    if ftype in (FileType.ZIP, FileType.JAR, FileType.APK):
        try:
            return read_zip_directory(inp.data.buffer()).end_offset
        except ParseFailed:
            return None
    if ftype is FileType.PDF:
        raw = inp.data.read(0, inp.data.size)
        pos = raw.rfind(b"%%EOF")
        if pos < 0:
            return None
        end = pos + 5
        while end < len(raw) and raw[end] in b"\r\n\x00 \t" and end - pos < 2048:
            end += 1
        return end
    if ftype is FileType.LNK:
        try:
            return inp.models.get(LNK).structure_size
        except ModelUnavailable:
            return None
    if ftype is FileType.RTF:
        raw = inp.data.read(0, inp.data.size)
        pos = raw.rfind(b"}")
        return pos + 1 if pos >= 0 else None
    return None


def extract_trailing(inp: ExtractInput) -> Out:
    """Data after the end of the format (GEN-008, LNK-005)."""
    end = format_end(inp.artifact.real_type, inp)
    if end is None or inp.data.size - end <= _TRAILING_MIN:
        return
    data = inp.data.read(end, min(inp.data.size - end, inp.limits.max_child_in_memory))
    if data.strip(b"\x00\r\n\t "):
        yield child("trailing", _V, LocationKind.TRAILING_DATA, data, offset=end, budget=inp.budget)


def _launch_cmdline(dict_bytes: bytes) -> str | None:
    norm = _norm_dict(dict_bytes)
    if not re.search(rb"/S\s{0,16}/Launch", norm):
        return None
    parts = []
    for key in (rb"/F\s{0,16}\(", rb"/P\s{0,16}\("):
        m = re.search(key, norm)
        if m:
            parts.append(_text_of(_literal(norm, m.end() - 1)))
    return " ".join(dict.fromkeys(parts)) or None


def extract_pdf_streams(inp: ExtractInput) -> Out:
    """``pdf_js`` children (JavaScript text) and ``cmdline`` children for ``/Launch``."""
    try:
        model = inp.models.get(PDF)
    except ModelUnavailable:
        return
    for obj_id, js in model.javascript_sources:
        yield child(
            "pdf_streams",
            _V,
            LocationKind.PDF_OBJECT,
            js.encode("utf-8", "backslashreplace"),
            object_id=obj_id,
            name_raw=f"obj{obj_id}.js",
            synthetic_name=True,
            type_hint=FileType.PDF_JS,
            budget=inp.budget,
        )
    for obj in model.objects:
        cmd = _launch_cmdline(obj.dictionary_text.encode("latin-1", "replace"))
        if cmd:
            yield child(
                "pdf_streams",
                _V,
                LocationKind.PDF_OBJECT,
                cmd.encode("utf-8", "backslashreplace"),
                object_id=obj.obj_id,
                name_raw=f"obj{obj.obj_id}.cmdline",
                synthetic_name=True,
                type_hint=FileType.CMDLINE,
                budget=inp.budget,
            )


def extract_pdf_embedded(inp: ExtractInput) -> Out:
    """Decoded ``/EmbeddedFile`` streams named by their ``/UF``/``/F`` (PDF-004)."""
    try:
        model = inp.models.get(PDF)
    except ModelUnavailable:
        return
    raw = inp.data.read(0, inp.data.size)
    by_id = {o.obj_id: o for o in scan_objects(raw, inp.budget)}
    for name, obj_id in model.embedded_files:
        obj = by_id.get(obj_id)
        if obj is None or obj.stream_offset is None:
            continue
        stream = raw[obj.stream_offset : obj.stream_offset + obj.stream_length]
        try:
            data = decode_stream(stream, _filters(obj.dict_bytes), inp.budget, inp.limits)
            if data is not None and not _filters(obj.dict_bytes):
                inp.budget.consume(len(data))  # raw slice: not accounted by bounded_io
        except BudgetExceeded as exc:
            yield limit_event(exc, detail=f"pdf obj {obj_id}")
            continue
        except (ValueError, OSError, zlib.error) as exc:
            yield parse_issue(f"pdf embedded file obj {obj_id}", exc)
            continue
        if data:
            yield child(
                "pdf_embedded",
                _V,
                LocationKind.PDF_OBJECT,
                data,
                name_raw=name or f"obj{obj_id}.bin",
                synthetic_name=not name,
                object_id=obj_id,
                decode_chain=tuple(f.lstrip("/").lower() for f in _filters(obj.dict_bytes)),
            )


register_extractor("pe_resources", _V, GROUPS["pe_group"], extract_pe_resources)
register_extractor("pe_overlay", _V, GROUPS["pe_group"], extract_pe_overlay)
register_extractor(
    "trailing",
    _V,
    (FileType.IMAGE, FileType.PDF, FileType.ZIP, FileType.JAR, FileType.APK, FileType.RTF),
    extract_trailing,
)
register_extractor("pdf_streams", _V, (FileType.PDF,), extract_pdf_streams)
register_extractor("pdf_embedded", _V, (FileType.PDF,), extract_pdf_embedded)
