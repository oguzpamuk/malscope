"""``ole`` analyzer: stdlib MS-CFB + MS-OVBA backend (ADR-22, SEC-45).

Produces streams/storages, root CLSID, VBA modules (decompressed source),
encryption markers (``EncryptionInfo``/``EncryptedPackage``, BIFF FILEPASS,
Word FIB ``fEncrypted``), metadata (Summary/DocumentSummary property sets),
BIFF sheets and defined names, ``Ole10Native`` packages, CompObj ProgIDs and
URL-moniker URLs. CFB defects (FAT loops, short streams) go to ``defects``.
"""

from __future__ import annotations

import struct

from malscope.analyzers._cfb import Cfb
from malscope.analyzers._common import parse_guard
from malscope.analyzers._oleobj import (
    find_moniker_urls,
    parse_biff_globals,
    parse_compobj_progid,
    parse_ole10native,
    parse_property_set,
)
from malscope.analyzers._ovba import extract_vba
from malscope.analyzers._register import register
from malscope.analyzers.base import AnalyzerInput, AnalyzerSpec
from malscope.core.filetypes import FileType
from malscope.core.modelkeys import OLE
from malscope.core.parsed import OfficeSheet, OleModel, OleNativeObject, OleStream

__all__ = ["analyze_ole", "open_cfb"]

_SMALL = 1 << 20


def open_cfb(inp: AnalyzerInput) -> Cfb:
    """Parse the artifact as a compound file with the input's limits."""
    return Cfb.parse(
        inp.data.buffer(), budget=inp.budget, max_stream=inp.limits.max_child_in_memory
    )


def _word_encrypted(cfb: Cfb) -> bool:
    entry = cfb.find("WordDocument")
    if entry is None:
        return False
    fib = cfb.read(entry, 32)
    return len(fib) >= 12 and bool(struct.unpack_from("<H", fib, 10)[0] & 0x0100)


def _natives(cfb: Cfb) -> list[OleNativeObject]:
    out = []
    for entry in cfb.streams():
        if entry.name.lower() != "\x01ole10native":
            continue
        try:
            pkg = parse_ole10native(cfb.read(entry, _SMALL))
        except ValueError:
            continue
        out.append(OleNativeObject(entry.path, pkg.label, pkg.source_path, pkg.temp_path, pkg.size))
    return out


def _metadata(cfb: Cfb) -> dict[str, str]:
    meta: dict[str, str] = {}
    for path, doc in (("\x05SummaryInformation", False), ("\x05DocumentSummaryInformation", True)):
        entry = cfb.find(path)
        if entry is not None:
            meta.update(parse_property_set(cfb.read(entry, 65536), doc))
    return meta


def _workbook(cfb: Cfb) -> tuple[list[OfficeSheet], list[str], bool]:
    entry = cfb.find("Workbook") or cfb.find("Book")
    if entry is None:
        return [], [], False
    return parse_biff_globals(cfb.read(entry, 16 * _SMALL))


def _links(cfb: Cfb) -> tuple[list[str], list[tuple[str, str]]]:
    progids: list[str] = []
    pairs: list[tuple[str, str]] = []
    for entry in cfb.streams():
        low = entry.name.lower()
        if low == "\x01compobj":
            pid = parse_compobj_progid(cfb.read(entry, 4096))
            if pid and pid not in progids:
                progids.append(pid)
        elif low in ("\x01ole", "\x01ole10native", "contents") and entry.size < 4 * _SMALL:
            _urls, found = find_moniker_urls(cfb.read(entry))
            pairs += found
    return progids, list(dict.fromkeys(pairs))


def analyze_ole(inp: AnalyzerInput) -> OleModel:
    """Produce the :class:`OleModel` with the stdlib backend."""
    with parse_guard("ole"):
        cfb = open_cfb(inp)
        cfb.validate_chains()
        modules, vba_defects = extract_vba(cfb)
        names = {e.path.lower() for e in cfb.entries}
        sheets, defined, filepass = _workbook(cfb)
        progids, monikers = _links(cfb)
        encrypted = (
            {"encryptioninfo", "encryptedpackage"} <= names or filepass or _word_encrypted(cfb)
        )
        meta = _metadata(cfb)
        if progids:
            meta["prog_ids"] = ",".join(progids)
        has_vba = bool(modules) or any(n.endswith("/vba/dir") or n == "vba/dir" for n in names)
        return OleModel(
            streams=tuple(OleStream(e.path, e.size) for e in cfb.streams()),
            root_clsid=cfb.root.clsid if cfb.root else None,
            has_vba=has_vba,
            vba_modules=tuple(modules),
            is_encrypted=encrypted,
            defects=tuple(dict.fromkeys(cfb.defects + vba_defects)),
            metadata=meta,
            sheets=tuple(sheets),
            defined_names=tuple(defined),
            native_objects=tuple(_natives(cfb)),
            moniker_urls=tuple(monikers),
            storages=tuple(OleStream(e.path, 0, e.clsid) for e in cfb.storages()),
            prog_ids=tuple(progids),
        )


register(
    "ole",
    AnalyzerSpec(
        key=OLE, applies_to=frozenset({FileType.OLE_OFFICE, FileType.MSI}), fn=analyze_ole
    ),
)
