"""``pdf`` analyzer: own bounded tokenizer (SEC-46, PDF-001..012).

* Objects are found by a linear ``N G obj`` scan (no object-graph recursion);
  dictionaries are inspected with bounded regexes only, so 100 000 nested
  ``[`` cannot exhaust the stack (ST-16) and numbers are limited to 10 digits
  (ST-17).
* ``/Length`` is never trusted: the stream end is confirmed by ``endstream``.
* Filters: FlateDecode, ASCIIHexDecode, ASCII85Decode via ``safety.bounded_io``;
  chains longer than ``max_pdf_filter_chain`` are not decoded; output is
  capped by ``max_pdf_stream_output``.
* Object streams (``/ObjStm``) are decoded and their objects reported with
  ``in_object_stream=True`` (PDF-009).
* The ``startxref``/``/Prev`` chain is walked with a visited set only to
  detect loops (ST-14); it is not needed for parsing.
* JavaScript is never executed; it is extracted as text.
"""

from __future__ import annotations

import bisect
import re
import zlib
from collections.abc import Iterator
from dataclasses import dataclass

from malscope.analyzers._common import decode, parse_guard
from malscope.analyzers._register import register
from malscope.analyzers.base import AnalyzerInput, AnalyzerSpec
from malscope.core.context import ByteView
from malscope.core.enums import LimitName
from malscope.core.errors import BudgetExceeded, ParseFailed
from malscope.core.filetypes import FileType
from malscope.core.modelkeys import PDF
from malscope.core.parsed import PdfModel, PdfObject
from malscope.safety.bounded_io import ascii85_decode_bounded, asciihex_decode_bounded, inflate_all
from malscope.safety.limits import Budget, Limits

__all__ = [
    "KEYWORDS",
    "analyze_pdf",
    "decode_stream",
    "is_binary_stream",
    "iter_decoded_streams",
    "normalize_name",
    "scan_objects",
]

KEYWORDS = (
    "/JS",
    "/JavaScript",
    "/AA",
    "/OpenAction",
    "/Launch",
    "/EmbeddedFile",
    "/EmbeddedFiles",
    "/URI",
    "/SubmitForm",
    "/GoToR",
    "/GoToE",
    "/ImportData",
    "/RichMedia",
    "/XFA",
    "/JBIG2Decode",
    "/AcroForm",
    "/Encrypt",
    "/ObjStm",
    "/Flash",
    "/3D",
    "/Sound",
    "/Movie",
    "/Page",
    "/Annot",
    "/XObject",
    "/Image",
)
_OBJ = re.compile(rb"(\d{1,10})\s{1,16}(\d{1,5})\s{1,16}obj\b")
_NAME = re.compile(rb"/[^\s/<>\[\]()%{}]{0,127}")
_FILTER = re.compile(rb"/Filter\s{0,16}(\[[^\]]{0,2048}\]|/[^\s/<>\[\]()%{}]{1,127})")
_LENGTH = re.compile(rb"/Length\s{1,16}(\d{1,10})(?!\s{1,16}\d{1,5}\s{1,16}R)")
_REF = re.compile(rb"(\d{1,10})\s{1,16}(\d{1,5})\s{1,16}R")
_S = re.compile(rb"/S\s{0,16}(/[^\s/<>\[\]()%{}]{1,64})")
#: Objects decoded from all object streams together (SECBUG-03d).
_MAX_OBJSTM_OBJECTS = 100_000
#: URI literals read per object and in total; each read at most ``_MAX_URI`` bytes.
_MAX_URIS = 4_096
_MAX_URI = 8_192
_MAX_OBJECTS = 100_000
_MAX_DICT = 64 * 1024
_MAX_STRING = 1 << 20
_SUPPORTED = {"/FlateDecode", "/Fl", "/ASCIIHexDecode", "/AHx", "/ASCII85Decode", "/A85"}


def normalize_name(raw: bytes) -> str:
    """``/J#61vaScript`` -> ``/JavaScript`` (invalid escapes kept verbatim)."""
    text = raw.decode("latin-1")
    if "#" not in text:
        return text
    out = []
    i = 0
    while i < len(text):
        if (
            text[i] == "#"
            and i + 2 < len(text) + 1
            and re.fullmatch(r"[0-9A-Fa-f]{2}", text[i + 1 : i + 3])
        ):
            out.append(chr(int(text[i + 1 : i + 3], 16)))
            i += 3
        else:
            out.append(text[i])
            i += 1
    return "".join(out)


@dataclass(slots=True)
class _RawObj:
    obj_id: int
    gen: int
    offset: int
    dict_bytes: bytes
    stream_offset: int | None
    stream_length: int
    in_objstm: bool = False
    stream_data: bytes | None = None


def _filters(dict_bytes: bytes) -> tuple[str, ...]:
    m = _FILTER.search(dict_bytes)
    if m is None:
        return ()
    return tuple(normalize_name(n) for n in _NAME.findall(m.group(1)))


def _stream_bounds(
    data: bytes, dict_end: int, dict_bytes: bytes, endstreams: list[int]
) -> tuple[int | None, int]:
    """Start and length of a stream body; ``endstream`` found by bisection (SECBUG-03b)."""
    pos = dict_end + len(b"stream")
    if data[pos : pos + 2] == b"\r\n":
        pos += 2
    elif data[pos : pos + 1] in (b"\n", b"\r"):
        pos += 1
    m = _LENGTH.search(dict_bytes)
    if m is not None:
        declared = int(m.group(1))
        end = pos + declared
        if end <= len(data) and data[end : end + 32].lstrip().startswith(b"endstream"):
            return pos, declared
    i = bisect.bisect_left(endstreams, pos)
    if i >= len(endstreams):
        return pos, len(data) - pos
    real_end = endstreams[i]
    while real_end > pos and data[real_end - 1 : real_end] in (b"\n", b"\r"):
        real_end -= 1
    return pos, real_end - pos


def _positions(data: bytes, needle: bytes) -> list[int]:
    """Every offset of ``needle`` (one linear pass)."""
    out: list[int] = []
    pos = data.find(needle)
    while pos >= 0:
        out.append(pos)
        pos = data.find(needle, pos + len(needle))
    return out


def scan_objects(data: bytes, budget: Budget) -> list[_RawObj]:
    """Linear scan of top-level indirect objects (bounded, SEC-14/15).

    Every search is bounded by the next object header (and ``_MAX_DICT``), so
    the total work and the stored dictionary bytes are linear in the input
    (SECBUG-03b/c): no per-object 64 KB copies, no scan to the end of the
    file for every stream without ``/Length``.
    """
    heads: list[tuple[int, int, int, int]] = []  # (start, body_start, obj_id, gen)
    for m in _OBJ.finditer(data):
        if len(heads) >= _MAX_OBJECTS:
            break
        if m.start() and data[m.start() - 1 : m.start()].isdigit():
            continue
        if len(heads) % 256 == 0:
            budget.check()
        heads.append((m.start(), m.end(), int(m.group(1)), int(m.group(2))))
    endstreams: list[int] | None = None
    out: list[_RawObj] = []
    for i, (start, body_start, obj_id, gen) in enumerate(heads):
        if i % 256 == 0:
            budget.check()
        nxt = heads[i + 1][0] if i + 1 < len(heads) else len(data)
        limit = min(body_start + _MAX_DICT, max(nxt, body_start))
        stream_at = data.find(b"stream", body_start, limit)
        endobj_at = data.find(b"endobj", body_start, limit)
        if (
            stream_at >= 0
            and (endobj_at < 0 or stream_at < endobj_at)
            and data[max(stream_at - 3, body_start) : stream_at] != b"end"
        ):
            if endstreams is None:
                endstreams = _positions(data, b"endstream")
            dict_bytes = data[body_start:stream_at]
            s_off, s_len = _stream_bounds(data, stream_at, dict_bytes, endstreams)
        else:
            dict_bytes = data[body_start : endobj_at if endobj_at >= 0 else limit]
            s_off, s_len = None, 0
        out.append(_RawObj(obj_id, gen, start, dict_bytes, s_off, s_len))
    return out


def decode_stream(
    raw: bytes, filters: tuple[str, ...], budget: Budget, limits: Limits
) -> bytes | None:
    """Apply supported filters in order; ``None`` if unsupported or chain too long."""
    if len(filters) > limits.max_pdf_filter_chain or any(f not in _SUPPORTED for f in filters):
        return None
    out = raw
    cap = limits.max_pdf_stream_output
    for f in filters:
        if f in ("/FlateDecode", "/Fl"):
            out = inflate_all(out, budget, max_out=cap, limit=LimitName.PDF_STREAM_OUTPUT)
        elif f in ("/ASCIIHexDecode", "/AHx"):
            out = asciihex_decode_bounded(out, budget, max_out=cap)
        else:
            out = ascii85_decode_bounded(out, budget, max_out=cap)
    return out


def _raw_stream(data: bytes, obj: _RawObj) -> bytes:
    if obj.stream_data is not None:
        return obj.stream_data
    if obj.stream_offset is None:
        return b""
    return data[obj.stream_offset : obj.stream_offset + obj.stream_length]


def _safe_decode(data: bytes, obj: _RawObj, budget: Budget, limits: Limits) -> bytes | None:
    try:
        return decode_stream(_raw_stream(data, obj), _filters(obj.dict_bytes), budget, limits)
    except BudgetExceeded as exc:
        if exc.limit in (LimitName.TOTAL_UNPACKED_BYTES, LimitName.ROOT_TIMEOUT):
            raise
        return None
    except (ValueError, OSError, zlib.error):
        return None


def _objstm(
    data: bytes, obj: _RawObj, budget: Budget, limits: Limits, budget_left: int = 10_000
) -> list[_RawObj]:
    if budget_left <= 0:
        return []
    decoded = _safe_decode(data, obj, budget, limits)
    if decoded is None:
        return []
    n_m = re.search(rb"/N\s{1,16}(\d{1,7})", obj.dict_bytes)
    f_m = re.search(rb"/First\s{1,16}(\d{1,10})", obj.dict_bytes)
    if n_m is None or f_m is None:
        return []
    count, first = min(int(n_m.group(1)), 10_000, max(budget_left, 0)), int(f_m.group(1))
    nums = [int(x) for x in re.findall(rb"\d{1,10}", decoded[:first])[: 2 * count]]
    pairs = list(zip(nums[0::2], nums[1::2], strict=False))
    # Each object ends at the next *larger* offset, so slices never overlap and the
    # stored bytes are bounded by the decoded stream (SECBUG-03d: alternating
    # offsets used to give every object its own 64 KB copy).
    starts = sorted({off for _, off in pairs})
    body = len(decoded) - first
    out = []
    used: set[int] = set()
    for oid, off in pairs:
        if not 0 <= off < body or off in used:
            continue
        used.add(off)
        j = bisect.bisect_right(starts, off)
        end = starts[j] if j < len(starts) else body
        text = decoded[first + off : first + min(end, off + _MAX_DICT)]
        out.append(_RawObj(oid, 0, obj.stream_offset or obj.offset, text, None, 0, in_objstm=True))
    return out


def _literal(data: bytes, pos: int) -> bytes:
    """Parse a PDF literal string starting at ``(``; iterative, bounded."""
    return _literal_span(data, pos, _MAX_STRING)[0]


def _literal_span(  # noqa: C901 - PDF string escapes
    data: bytes, pos: int, max_len: int
) -> tuple[bytes, int]:
    """``_literal`` plus the index just after the consumed bytes."""
    out = bytearray()
    depth = 0
    i = pos
    end = min(len(data), pos + max_len)
    while i < end:
        c = data[i]
        if c == 0x5C and i + 1 < end:  # backslash
            nxt = data[i + 1 : i + 2]
            mapping = {b"n": b"\n", b"r": b"\r", b"t": b"\t", b"b": b"\b", b"f": b"\f"}
            if nxt in mapping:
                out += mapping[nxt]
            elif nxt.isdigit():
                m = re.match(rb"[0-7]{1,3}", data[i + 1 : i + 4])
                if m:
                    out.append(int(m.group(), 8) & 0xFF)
                    i += 1 + len(m.group())
                    continue
            elif nxt not in (b"\n", b"\r"):
                out += nxt
            i += 2
            continue
        if c == 0x28:
            depth += 1
            if depth == 1:
                i += 1
                continue
        elif c == 0x29:
            depth -= 1
            if depth == 0:
                return bytes(out), i + 1
        out.append(c)
        i += 1
    return bytes(out), i


def _text_of(raw: bytes) -> str:
    if raw.startswith(b"\xfe\xff"):
        return raw[2:].decode("utf-16-be", "backslashreplace")
    return decode(raw, "latin-1")


def _value_after(key: bytes, dict_bytes: bytes) -> tuple[str, bytes] | None:
    """Return ``("str"|"hex"|"ref"|"name", raw)`` for the value following ``key``."""
    m = re.search(re.escape(key) + rb"\s{0,16}", dict_bytes)
    if m is None:
        return None
    rest = dict_bytes[m.end() :]
    if rest[:1] == b"(":
        return "str", _literal(rest, 0)
    if rest[:1] == b"<" and rest[:2] != b"<<":
        hexed = rest[1 : rest.find(b">")] if b">" in rest else b""
        try:
            return "hex", bytes.fromhex(
                decode(re.sub(rb"\s", b"", hexed)) + ("0" if len(hexed) % 2 else "")
            )
        except ValueError:
            return None
    ref = _REF.match(rest)
    if ref is not None:
        return "ref", ref.group(1)
    nm = _NAME.match(rest)
    return ("name", nm.group()) if nm else None


@dataclass(slots=True)
class _Ctx:
    data: bytes
    objs: list[_RawObj]
    by_id: dict[int, _RawObj]
    budget: Budget
    limits: Limits


def _resolve_text(ctx: _Ctx, kind: str, raw: bytes) -> str | None:
    if kind in ("str", "hex"):
        return _text_of(raw)
    if kind == "ref":
        target = ctx.by_id.get(int(raw))
        if target is None:
            return None
        if target.stream_offset is not None or target.stream_data is not None:
            decoded = _safe_decode(ctx.data, target, ctx.budget, ctx.limits)
            return _text_of(decoded) if decoded is not None else None
        inner = _value_after(b"", target.dict_bytes.strip())
        return _text_of(inner[1]) if inner and inner[0] in ("str", "hex") else None
    return None


def _action_type(ctx: _Ctx, after: bytes) -> str | None:
    text = after.lstrip()
    if text[:2] == b"<<":
        m = _S.search(text[:1024])
        return normalize_name(m.group(1)) if m else None
    ref = _REF.match(text)
    if ref is not None and (target := ctx.by_id.get(int(ref.group(1)))) is not None:
        m = _S.search(target.dict_bytes)
        if m:
            return normalize_name(m.group(1))
        if target.dict_bytes.lstrip().startswith(b"["):
            return "/GoTo"
    if text[:1] == b"[":
        return "/GoTo"
    return None


def _open_actions(ctx: _Ctx) -> list[str]:
    out: list[str] = []
    for obj in ctx.objs:
        norm = _norm_dict(obj.dict_bytes)
        for key in (b"/OpenAction", b"/AA"):
            pos = norm.find(key)
            if pos < 0:
                continue
            seg = norm[pos + len(key) : pos + len(key) + 2048]
            if key == b"/AA":
                for ref in _REF.finditer(seg[: seg.find(b">>") if b">>" in seg else len(seg)]):
                    t = _action_type(ctx, ref.group(0))
                    if t:
                        out.append(t)
                for m in _S.finditer(seg[:512]):
                    out.append(normalize_name(m.group(1)))
            else:
                t = _action_type(ctx, seg)
                if t:
                    out.append(t)
    return list(dict.fromkeys(out))


def _norm_dict(raw: bytes) -> bytes:
    if b"#" not in raw:
        return raw
    return _NAME.sub(lambda m: normalize_name(m.group()).encode("latin-1", "replace"), raw)


def _javascript(ctx: _Ctx) -> list[tuple[int, str]]:
    out = []
    for obj in ctx.objs:
        norm = _norm_dict(obj.dict_bytes)
        if b"/JS" not in norm:
            continue
        val = _value_after(b"/JS", norm)
        if val is None:
            continue
        text = _resolve_text(ctx, *val)
        if text:
            out.append((obj.obj_id, text[:_MAX_STRING]))
    return out


def _uris(ctx: _Ctx) -> list[str]:
    """``/URI (...)`` values; one pass per dictionary (SECBUG-03e: was O(n^2))."""
    out: list[str] = []
    for obj in ctx.objs:
        raw = obj.dict_bytes
        consumed = 0
        for m in re.finditer(rb"/URI\s{0,16}\(", raw):
            if len(out) >= _MAX_URIS:
                break
            if m.start() < consumed:  # inside the previous literal: already read
                continue
            value, consumed = _literal_span(raw, m.end() - 1, _MAX_URI)
            out.append(_text_of(value))
        if len(out) >= _MAX_URIS:
            break
    return list(dict.fromkeys(out))


def _embedded(ctx: _Ctx) -> list[tuple[str, int]]:
    out: list[tuple[str, int]] = []
    referenced: set[int] = set()
    for obj in ctx.objs:
        norm = _norm_dict(obj.dict_bytes)
        if b"/EF" not in norm:
            continue
        name = ""
        for key in (b"/UF", b"/F"):
            val = _value_after(key, norm)
            if val and val[0] in ("str", "hex"):
                name = _text_of(val[1])
                break
        ef = re.search(
            rb"/EF\s{0,16}<<[^>]{0,256}?/F\s{1,16}(\d{1,10})\s{1,16}\d{1,5}\s{1,16}R", norm
        )
        target = int(ef.group(1)) if ef else obj.obj_id
        referenced.add(target)
        out.append((name, target))
    for obj in ctx.objs:
        if (
            b"/EmbeddedFile" in _norm_dict(obj.dict_bytes)
            and obj.obj_id not in referenced
            and obj.stream_offset is not None
        ):
            out.append(("", obj.obj_id))
    return out


def _xref_loop(data: bytes) -> bool:
    m = list(re.finditer(rb"startxref\s{1,16}(\d{1,10})", data[-(1 << 16) :]))
    if not m:
        return False
    seen: set[int] = set()
    pos: int | None = int(m[-1].group(1))
    while pos is not None and len(seen) < 4096:
        if pos in seen:
            return True
        seen.add(pos)
        window = data[pos : pos + (1 << 16)]
        trailer = window.find(b"trailer")
        start = trailer if trailer >= 0 else 0
        stop = window.find(b"startxref", start)
        prev = re.search(
            rb"/Prev\s{1,16}(\d{1,10})", window[start : stop if stop >= 0 else len(window)]
        )
        pos = int(prev.group(1)) if prev and pos < len(data) else None
    return False


def _encrypted(data: bytes, objs: list[_RawObj]) -> bool:
    for m in re.finditer(rb"trailer\s{0,16}<<", data):
        if b"/Encrypt" in data[m.end() : m.end() + 4096]:
            return True
    return any(b"/XRef" in o.dict_bytes and b"/Encrypt" in o.dict_bytes for o in objs)


#: Stream dictionaries whose payload is binary data, not text: embedded font
#: programs (``/Length1``-``/Length3``, CFF/OpenType ``/Subtype``) and images.
_BINARY_STREAM = re.compile(
    rb"/Length[123]\b|/Subtype\s{0,16}/(?:Image|Type1C|CIDFontType0C|OpenType)\b"
)


def is_binary_stream(dict_bytes: bytes) -> bool:
    """True if the stream dictionary describes a font program or an image."""
    return _BINARY_STREAM.search(dict_bytes[:4096]) is not None


def iter_decoded_streams(
    data: ByteView, budget: Budget, limits: Limits
) -> Iterator[tuple[int, bytes, bool]]:
    """Yield ``(obj_id, decoded, binary)`` for every decodable stream.

    ``binary`` marks font programs and images (:func:`is_binary_stream`); the
    text view keeps only long printable runs from those.
    """
    raw = data.read(0, data.size)
    for obj in scan_objects(raw, budget):
        if obj.stream_offset is None:
            continue
        decoded = _safe_decode(raw, obj, budget, limits)
        if decoded is not None:
            yield obj.obj_id, decoded, is_binary_stream(obj.dict_bytes)


def _model_objects(objs: list[_RawObj]) -> tuple[list[PdfObject], dict[str, int]]:
    out = []
    counts = dict.fromkeys(KEYWORDS, 0)
    for o in objs:
        raw_names = tuple(n.decode("latin-1") for n in _NAME.findall(o.dict_bytes)[:512])
        names = tuple(normalize_name(n.encode("latin-1")) for n in raw_names)
        for n in names:
            if n in counts:
                counts[n] += 1
        out.append(
            PdfObject(
                o.obj_id,
                o.gen,
                o.offset,
                names,
                raw_names,
                _filters(o.dict_bytes),
                o.stream_offset,
                o.stream_length,
                decode(o.dict_bytes[:4096], "latin-1"),
                o.in_objstm,
            )
        )
    return out, counts


def analyze_pdf(inp: AnalyzerInput) -> PdfModel:
    """Produce the :class:`PdfModel`."""
    with parse_guard("pdf"):
        data = inp.data.read(0, inp.data.size)
        hdr = data.find(b"%PDF-", 0, 1024 + 5)
        if hdr < 0:
            raise ParseFailed("pdf", "no %PDF header")
        vm = re.match(rb"%PDF-(\d\.\d{1,2})", data[hdr : hdr + 16])
        version = decode(vm.group(1)) if vm else None
        objs = scan_objects(data, inp.budget)
        left = _MAX_OBJSTM_OBJECTS
        for obj in list(objs):
            if b"/ObjStm" in obj.dict_bytes and obj.stream_offset is not None:
                inp.budget.check()
                inner = _objstm(data, obj, inp.budget, inp.limits, left)
                left -= len(inner)
                objs += inner
        by_id: dict[int, _RawObj] = {}
        for o in objs:  # last top-level definition wins; ObjStm objects fill gaps
            if not o.in_objstm or o.obj_id not in by_id:
                by_id[o.obj_id] = o
        ctx = _Ctx(data, objs, by_id, inp.budget, inp.limits)
        model_objs, counts = _model_objects(objs)
        last_eof = data.rfind(b"%%EOF")
        after = len(data[last_eof + 5 :].lstrip(b"\r\n\x00 \t")) if last_eof >= 0 else 0
        defects = ["xref_prev_loop"] if _xref_loop(data) else []
        defects += [
            f"filter_chain_too_long:{o.obj_id}"
            for o in model_objs
            if len(o.filters) > inp.limits.max_pdf_filter_chain
        ]
        return PdfModel(
            version=version,
            header_offset=hdr,
            eof_count=data.count(b"%%EOF"),
            objects=tuple(model_objs),
            keyword_counts=counts,
            encrypted=_encrypted(data, objs),
            open_action_types=tuple(_open_actions(ctx)),
            javascript_sources=tuple(_javascript(ctx)),
            uris=tuple(_uris(ctx)),
            embedded_files=tuple(_embedded(ctx)),
            bytes_after_last_eof=after,
            defects=tuple(defects),
        )


register("pdf", AnalyzerSpec(key=PDF, applies_to=frozenset({FileType.PDF}), fn=analyze_pdf))
