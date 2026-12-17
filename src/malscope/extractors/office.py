"""Office/RTF extractors: ``ole_streams``, ``vba``, ``ooxml_parts``, ``rtf_objects``.

Stream and part names only go to ``Location.path`` / display fields (SEC-21).
"""

from __future__ import annotations

import io
import struct
import zipfile
from collections.abc import Iterator

from malscope.analyzers._cfb import Cfb
from malscope.analyzers._oleobj import parse_ole1, parse_ole10native
from malscope.analyzers._ovba import extract_vba
from malscope.analyzers._zipdir import read_zip_directory
from malscope.analyzers.rtf import iter_rtf_objects
from malscope.core.enums import LimitName, LocationKind
from malscope.core.errors import BudgetExceeded, ParseFailed
from malscope.core.filetypes import FileType
from malscope.core.models import LimitEvent
from malscope.extractors._base import child, limit_event, parse_issue, register_extractor
from malscope.extractors.base import ChildCandidate, ExtractInput, ExtractionIssue
from malscope.safety.bounded_io import collect, stream_zip_entry

__all__ = [
    "extract_ole_streams",
    "extract_ooxml_parts",
    "extract_rtf_objects",
    "extract_vba_sources",
]

_V = "1.0.0"
Out = Iterator[ChildCandidate | LimitEvent | ExtractionIssue]
_RAW_STREAMS = {"package", "contents", "conents"}
_OOXML_PREFIXES = ("embeddings/", "activex/")


def _cfb(inp: ExtractInput) -> Cfb | None:
    try:
        return Cfb.parse(
            inp.data.buffer(), budget=inp.budget, max_stream=inp.limits.max_child_in_memory
        )
    except ParseFailed:
        return None


def extract_ole_streams(inp: ExtractInput) -> Out:
    """``Ole10Native`` payloads and raw ``Package``/``CONTENTS`` streams of embedded objects."""
    cfb = _cfb(inp)
    if cfb is None:
        # Reported once here; ``vba`` reads the same CFB and stays quiet (CR-07).
        yield parse_issue("ole container (cfb) unreadable")
        return
    for entry in cfb.streams():
        low = entry.name.lower()
        try:
            if low == "\x01ole10native":
                raw = cfb.read(entry)
                pkg = parse_ole10native(raw)
                data = raw[pkg.offset : pkg.offset + pkg.size]
                if data:
                    yield child(
                        "ole_streams",
                        _V,
                        LocationKind.OLE_STREAM,
                        data,
                        name_raw=pkg.label or entry.path,
                        path=entry.path,
                    )
            elif low in _RAW_STREAMS and entry.size:
                yield child(
                    "ole_streams", _V, LocationKind.OLE_STREAM, cfb.read(entry), name_raw=entry.path
                )
        except BudgetExceeded as exc:
            yield limit_event(exc, detail="ole stream")
        except ValueError as exc:
            yield parse_issue(f"ole stream {entry.path}", exc)


def extract_vba_sources(inp: ExtractInput) -> Out:
    """One ``vba_source`` child per decompressed VBA module (OLE2 / vbaProject.bin)."""
    cfb = _cfb(inp)
    if cfb is None:
        return
    modules, _defects = extract_vba(cfb)
    for mod in modules:
        yield child(
            "vba",
            _V,
            LocationKind.VBA_MODULE,
            mod.code.encode("utf-8", "backslashreplace"),
            name_raw=f"{mod.name}.vba",
            synthetic_name=True,
            path=mod.stream_path,
            type_hint=FileType.VBA_SOURCE,
            budget=inp.budget,
        )


def extract_ooxml_parts(inp: ExtractInput) -> Out:
    """``*/embeddings/*``, ``activeX`` binaries and ``vbaProject.bin`` of an OOXML package."""
    try:  # entry limit before ZipFile parses the whole CD (SECBUG-01, ST-15)
        zd = read_zip_directory(
            inp.data.buffer(), max_entries=inp.limits.max_archive_entries_listed
        )
    except ParseFailed:
        zd = None  # ZipFile below reports the open failure
    if zd is not None and zd.truncated:
        yield LimitEvent(
            LimitName.ARCHIVE_ENTRIES_LISTED,
            inp.limits.max_archive_entries_listed,
            zd.entries_total,
            detail="ooxml package",
        )
        return
    try:
        zf = zipfile.ZipFile(io.BytesIO(inp.data.buffer()))
    except (zipfile.BadZipFile, OSError, ValueError) as exc:
        yield parse_issue("ooxml package (zip) open", exc)
        return
    with zf:
        for info in zf.infolist():
            low = info.filename.lower()
            wanted = low.endswith("vbaproject.bin") or any(f"/{p}" in low for p in _OOXML_PREFIXES)
            if info.is_dir() or not wanted or info.flag_bits & 1:
                continue
            try:
                data = collect(
                    stream_zip_entry(
                        zf, info, inp.budget, inp.limits, max_out=inp.limits.max_child_in_memory
                    )
                )
            except BudgetExceeded as exc:
                yield limit_event(exc, detail="ooxml part")
                continue
            except (zipfile.BadZipFile, NotImplementedError, OSError, EOFError) as exc:
                yield parse_issue(f"ooxml part {info.filename[:80]}", exc)
                continue
            yield child(
                "ooxml_parts",
                _V,
                LocationKind.OOXML_PART,
                data,
                name_raw=info.filename,
                offset=info.header_offset,
            )


def extract_rtf_objects(inp: ExtractInput) -> Out:
    r"""``\\objdata`` -> OLE1 native data (Package payload unwrapped)."""
    data = inp.data.read(0, inp.data.size)
    try:
        objects = list(iter_rtf_objects(data, inp.budget, inp.limits))
    except BudgetExceeded as exc:
        yield limit_event(exc, detail="rtf objdata")
        return
    for obj in objects:
        payload, name = obj.data, obj.model.objclass
        chain: tuple[str, ...] = ("hex",)
        try:
            ole1 = parse_ole1(obj.data)
            native = obj.data[ole1.native_offset : ole1.native_offset + ole1.native_size]
            payload, chain = native or obj.data, ("hex", "ole1")
            if ole1.class_name.lower() == "package" and native:
                pkg = parse_ole10native(struct.pack("<I", len(native)) + native)
                payload = native[pkg.offset - 4 : pkg.offset - 4 + pkg.size] or native
                name, chain = pkg.label or name, ("hex", "ole1", "package")
        except (ValueError, struct.error):
            pass
        if payload:
            yield child(
                "rtf_objects",
                _V,
                LocationKind.RTF_OBJECT,
                payload,
                name_raw=name,
                offset=obj.model.offset,
                decode_chain=chain,
            )


register_extractor("ole_streams", _V, (FileType.OLE_OFFICE,), extract_ole_streams)
register_extractor("vba", _V, (FileType.OLE_OFFICE,), extract_vba_sources)
register_extractor("ooxml_parts", _V, (FileType.OOXML,), extract_ooxml_parts)
register_extractor("rtf_objects", _V, (FileType.RTF,), extract_rtf_objects)
