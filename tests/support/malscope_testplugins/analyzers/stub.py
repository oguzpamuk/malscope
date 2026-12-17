"""Stub analyzers registered in the real ``ANALYZERS`` registry."""

from __future__ import annotations

import os
import time

from malscope.analyzers.base import ANALYZERS, AnalyzerInput, AnalyzerSpec
from malscope.core.errors import ParseFailed
from malscope.core.filetypes import ALL_TYPES, GROUPS
from malscope.core.modelkeys import PE, TEXT
from malscope.core.parsed import PeModel, TextView


def analyze_text(inp: AnalyzerInput) -> TextView:
    """Latin-1 text view with behaviour markers."""
    raw = inp.data.head(1 << 20)
    leaf = not raw.startswith(b"CONT")  # markers act only on leaf data, not on containers
    if leaf and b"HANG-ANALYZE" in raw:
        time.sleep(3600)
    if leaf and b"CRASH-ANALYZE" in raw:
        os._exit(13)
    if leaf and b"PARSE-FAIL" in raw:
        raise ValueError("stub parse failure")
    return TextView(text=raw.decode("latin-1"))


def analyze_pe(inp: AnalyzerInput) -> PeModel:
    """Minimal PE model; ``BROKEN`` -> ParseFailed."""
    if b"BROKEN" in inp.data.head(4096):
        raise ParseFailed("pe", "broken header")
    return PeModel(
        machine=0x14C,
        is_64bit=False,
        is_dll=False,
        is_driver=False,
        subsystem=2,
        timestamp=0,
        entry_point_rva=0x1000,
        image_base=0x400000,
        dll_characteristics=0,
        checksum=0,
        computed_checksum=None,
        sections=(),
        imports=(),
        exports=(),
        resources=(),
        overlay_offset=None,
        overlay_size=0,
        has_tls_callbacks=False,
    )


ANALYZERS.add("text", AnalyzerSpec(key=TEXT, applies_to=ALL_TYPES, fn=analyze_text))
ANALYZERS.add("pe", AnalyzerSpec(key=PE, applies_to=GROUPS["pe_group"], fn=analyze_pe))
