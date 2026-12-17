"""``ooxml`` analyzer: zipfile + ``safety.xml`` (SEC-40/41).

Relationships (``TargetMode="External"`` targets are recorded, never
resolved), content types, ``vbaProject.bin`` (stdlib CFB + MS-OVBA),
workbook sheets/defined names, XLM macro-sheet formulas, Word field codes
(``w:instrText`` joined per field, ``w:fldSimple``), DDE links, ActiveX
CLSIDs, OLE ProgIDs and ``docProps`` metadata. Parts containing a DTD are
listed in ``xml_with_dtd`` and not parsed (XXE, ST-18).
"""

from __future__ import annotations

import io
import posixpath
import re
import zipfile
from collections.abc import Iterator
from dataclasses import dataclass, field

from malscope.analyzers._cfb import Cfb
from malscope.analyzers._common import parse_guard
from malscope.analyzers._ovba import extract_vba
from malscope.analyzers._register import register
from malscope.analyzers._zipdir import read_zip_directory
from malscope.analyzers.base import AnalyzerInput, AnalyzerSpec
from malscope.analyzers.typedetect.zip_subtype import classify_zip_names
from malscope.core.enums import LimitName
from malscope.core.errors import BudgetExceeded, ParseFailed
from malscope.core.filetypes import FileType
from malscope.core.modelkeys import OOXML
from malscope.core.parsed import OfficeSheet, OoxmlModel, OoxmlRelationship, VbaModule
from malscope.safety.bounded_io import stream_zip_entry
from malscope.safety.xml import XmlElement, XmlRejected, has_dtd, local_name, safe_xml_fromstring

__all__ = ["analyze_ooxml", "iter_parts", "rels_source"]

_XML_EXT = (".xml", ".rels", ".vml")
_MAX_PART = 64 * 1024 * 1024
_MAX_XML_TOTAL = 256 * 1024 * 1024
_DDE_FORMULA = re.compile(r"\w{1,64}\|'[^']{0,1024}'!")
_STATE = {"hidden": "hidden", "veryhidden": "veryHidden"}


def rels_source(rels_path: str) -> str:
    """``word/_rels/document.xml.rels`` -> ``word/document.xml`` (``""`` for the package)."""
    folder, _, name = rels_path.rpartition("/")
    base = folder[: -len("_rels")].rstrip("/") if folder.endswith("_rels") else folder
    src = name[: -len(".rels")]
    return posixpath.join(base, src) if base else src


def iter_parts(
    inp: AnalyzerInput, zf: zipfile.ZipFile, suffixes: tuple[str, ...]
) -> Iterator[tuple[str, bytes]]:
    """Yield ``(name, bytes)`` of unencrypted parts with ``suffixes`` (bounded)."""
    total = 0
    for info in zf.infolist():
        if info.is_dir() or info.flag_bits & 1 or not info.filename.lower().endswith(suffixes):
            continue
        if total > _MAX_XML_TOTAL:
            return
        try:
            data = b"".join(stream_zip_entry(zf, info, inp.budget, inp.limits, max_out=_MAX_PART))
        except BudgetExceeded as exc:
            if exc.limit in (LimitName.TOTAL_UNPACKED_BYTES, LimitName.ROOT_TIMEOUT):
                raise
            continue  # bomb-like or overlapping part: skipped, reported by the archive view
        total += len(data)
        yield info.filename, data


@dataclass
class _State:
    content_types: dict[str, str] = field(default_factory=dict)
    rels: list[OoxmlRelationship] = field(default_factory=list)
    dtd: list[str] = field(default_factory=list)
    sheets: list[tuple[str, str, str]] = field(default_factory=list)  # name, state, rid
    defined: list[str] = field(default_factory=list)
    formulas: list[str] = field(default_factory=list)
    fields: list[str] = field(default_factory=list)
    dde: list[str] = field(default_factory=list)
    activex: list[str] = field(default_factory=list)
    progids: list[str] = field(default_factory=list)
    meta: dict[str, str] = field(default_factory=dict)


def _content_types(root: XmlElement, st: _State) -> None:
    for el in root:
        tag = local_name(el.tag)
        if tag == "Override":
            st.content_types[el.get("PartName", "")] = el.get("ContentType", "")
        elif tag == "Default":
            st.content_types["*." + el.get("Extension", "").lower()] = el.get("ContentType", "")


def _rels(name: str, root: XmlElement, st: _State) -> None:
    src = rels_source(name)
    for el in root:
        if local_name(el.tag) != "Relationship":
            continue
        st.rels.append(
            OoxmlRelationship(
                source_part=src,
                rel_id=el.get("Id", ""),
                rel_type=el.get("Type", ""),
                target=el.get("Target", ""),
                external=el.get("TargetMode", "").lower() == "external",
            )
        )


def _fields(root: XmlElement, st: _State) -> None:
    current: list[str] | None = None
    for el in root.iter():
        tag = local_name(el.tag)
        if tag == "fldChar":
            kind = next((v for k, v in el.attrib.items() if local_name(k) == "fldCharType"), "")
            if kind == "begin":
                current = []
            elif kind == "end" and current is not None:
                st.fields.append("".join(current).strip())
                current = None
        elif tag == "instrText" and current is not None:
            current.append(el.text or "")
        elif tag == "fldSimple":
            instr = next((v for k, v in el.attrib.items() if local_name(k) == "instr"), "")
            st.fields.append(instr.strip())


def _workbook(root: XmlElement, st: _State) -> None:
    for el in root.iter():
        tag = local_name(el.tag)
        if tag == "sheet":
            rid = next((v for k, v in el.attrib.items() if local_name(k) == "id"), "")
            state = _STATE.get(el.get("state", "").lower(), "visible")
            st.sheets.append((el.get("name", ""), state, rid))
        elif tag == "definedName":
            st.defined.append(el.get("name", ""))


def _generic(name: str, root: XmlElement, st: _State) -> None:  # noqa: C901 - flat tag switch
    low = name.lower()
    for el in root.iter():
        tag = local_name(el.tag)
        attrs = {local_name(k): v for k, v in el.attrib.items()}
        if tag == "f" and el.text:
            if "macrosheets/" in low:
                st.formulas.append(el.text)
            if _DDE_FORMULA.search(el.text):
                st.dde.append(el.text)
        elif tag == "ddeLink":
            st.dde.append(f"{attrs.get('ddeService', '')}|{attrs.get('ddeTopic', '')}")
        elif tag == "OLEObject" and attrs.get("ProgID"):
            st.progids.append(attrs["ProgID"])
        elif tag == "ocx" and "classid" in attrs:
            st.activex.append(attrs["classid"])
    if low.startswith("docprops/"):
        for el in root:
            if el.text and el.text.strip():
                st.meta[local_name(el.tag)] = el.text.strip()[:512]


def _dispatch(name: str, root: XmlElement, st: _State) -> None:
    low = name.lower()
    if low == "[content_types].xml":
        _content_types(root, st)
    elif low.endswith(".rels"):
        _rels(name, root, st)
    else:
        if low.startswith("word/"):
            _fields(root, st)
        if low.endswith("workbook.xml"):
            _workbook(root, st)
        _generic(name, root, st)


def _sheets(st: _State) -> list[OfficeSheet]:
    targets = {
        (r.source_part, r.rel_id): r
        for r in st.rels
        if r.source_part.lower().endswith("workbook.xml")
    }
    out = []
    for name, state, rid in st.sheets:
        rel = next((r for (src, rel_id), r in targets.items() if rel_id == rid), None)
        kind, part = "worksheet", None
        if rel is not None:
            rtype = rel.rel_type.lower()
            kind = next(
                (k for k in ("macrosheet", "chartsheet", "dialogsheet") if k in rtype), "worksheet"
            )
            part = posixpath.normpath(
                posixpath.join(posixpath.dirname(rel.source_part), rel.target)
            )
        out.append(OfficeSheet(name, kind, state, part))
    return out


def _vba(inp: AnalyzerInput, zf: zipfile.ZipFile) -> tuple[bool, list[VbaModule]]:
    found = False
    modules: list[VbaModule] = []
    for info in zf.infolist():
        if not info.filename.lower().endswith("vbaproject.bin") or info.flag_bits & 1:
            continue
        found = True
        data = b"".join(
            stream_zip_entry(
                zf, info, inp.budget, inp.limits, max_out=inp.limits.max_child_in_memory
            )
        )
        try:
            mods, _defects = extract_vba(Cfb.parse(data, budget=inp.budget, name="ooxml"))
        except ParseFailed:
            continue
        modules += [VbaModule(m.name, f"{info.filename}:{m.stream_path}", m.code) for m in mods]
    return found, modules


def analyze_ooxml(inp: AnalyzerInput) -> OoxmlModel:
    """Produce the :class:`OoxmlModel`."""
    with parse_guard("ooxml"):
        zd = read_zip_directory(
            inp.data.buffer(), max_entries=inp.limits.max_archive_entries_listed
        )
        if zd.truncated:
            raise ParseFailed("ooxml", "too many entries")
        st = _State()
        with zipfile.ZipFile(io.BytesIO(inp.data.buffer())) as zf:
            parts = tuple(i.filename for i in zf.infolist())
            for name, data in iter_parts(inp, zf, _XML_EXT):
                inp.budget.check()
                if has_dtd(data):
                    st.dtd.append(name)
                    continue
                try:
                    root = safe_xml_fromstring(data, max_depth=inp.limits.max_parse_depth)
                except XmlRejected:
                    continue
                _dispatch(name, root, st)
            has_vba, modules = _vba(inp, zf)
        has_vba = has_vba or any("vbaproject" in v.lower() for v in st.content_types.values())
        _t, subtype = classify_zip_names([p.encode() for p in parts])
        sheets = _sheets(st)
        return OoxmlModel(
            subtype=inp.artifact.type_info.subtype or subtype or "ooxml",
            parts=parts,
            content_types=st.content_types,
            relationships=tuple(st.rels),
            has_vba_project=has_vba,
            vba_modules=tuple(modules),
            xml_with_dtd=tuple(st.dtd),
            hidden_sheets=tuple(s.name for s in sheets if s.state != "visible"),
            metadata=st.meta,
            sheets=tuple(sheets),
            defined_names=tuple(st.defined),
            macro_formulas=tuple(st.formulas),
            field_codes=tuple(f for f in st.fields if f),
            dde_links=tuple(dict.fromkeys(st.dde)),
            activex_clsids=tuple(dict.fromkeys(st.activex)),
            ole_progids=tuple(dict.fromkeys(st.progids)),
        )


register("ooxml", AnalyzerSpec(key=OOXML, applies_to=frozenset({FileType.OOXML}), fn=analyze_ooxml))
