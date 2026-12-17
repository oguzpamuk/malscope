"""GEN regressions from docs/review/ANALYST_REVIEW.md (ANL-02, 06, 09, 11/GEN-009, 22)."""

from __future__ import annotations

import base64
from dataclasses import replace
from typing import Any

from malscope.checks.gen import (
    gen_001_extension_mismatch as g001,
)
from malscope.checks.gen import (
    gen_006_risky_extension as g006,
)
from malscope.checks.gen import (
    gen_007_polyglot as g007,
)
from malscope.checks.gen import (
    gen_009_embedded_pe as g009,
)
from malscope.checks.gen import (
    gen_017_decoded_blob as g017,
)
from malscope.core.check import CheckOutcome
from malscope.core.enums import CheckStatus, LocationKind
from malscope.core.filetypes import FileType as F
from malscope.core.modelkeys import TEXT
from malscope.core.models import ChildSummary, ExtractionRecord, Location
from malscope.core.parsed import TextView
from malscope.testing import make_check_context


def _ctx(real: F, data: bytes = b"", *, record: ExtractionRecord | None = None, **kw: Any):
    ctx = make_check_context(real, data, **kw)
    if record is not None:
        ctx.node = replace(ctx.node, extraction=record)
    return ctx


def _record(name: str, *, synthetic: bool, extractor: str = "html_scripts") -> ExtractionRecord:
    return ExtractionRecord(
        extractor=extractor,
        extractor_version="1",
        location=Location(kind=LocationKind.HTML_ELEMENT, offset=10),
        name_raw_b64=base64.b64encode(name.encode()).decode(),
        name_synthetic=synthetic,
    )


def test_anl02_name_checks_skip_pipeline_names() -> None:
    synthetic = _record("script0.js", synthetic=True)
    for fn in (g001.gen_extension_mismatch, g006.gen_risky_extension):
        out: CheckOutcome = fn(_ctx(F.HTML_SCRIPT, record=synthetic, name="script0.js"))
        assert out.status is CheckStatus.NOT_APPLICABLE, fn
    # a real (user-visible) name keeps the check working
    real = _record("invoice.pdf", synthetic=False, extractor="zip")
    out = g001.gen_extension_mismatch(_ctx(F.PE_EXE, record=real, name="invoice.pdf"))
    assert out.status is CheckStatus.HIT


def test_anl02_extractor_marks_synthetic_names() -> None:
    from malscope.extractors._base import child

    named = child("zip", "1", LocationKind.ARCHIVE_ENTRY, b"x", name_raw="a.txt")
    unnamed = child("trailing", "1", LocationKind.TRAILING_DATA, b"x", offset=4)
    made_up = child(
        "html_scripts", "1", LocationKind.HTML_ELEMENT, b"x", name_raw="s.js", synthetic_name=True
    )
    assert not named.record.name_synthetic
    assert unnamed.record.name_synthetic and made_up.record.name_synthetic


def _blob_text(prefix: str, payload: bytes) -> str:
    return prefix + payload.hex() + "}"


def test_anl06_rtf_native_hex_is_not_a_blob() -> None:
    png = b"\x89PNG\r\n\x1a\n" + b"\x00" * 1200
    for group in ("{\\pict\\pngblip\\picw10\\pich10 ", "{\\*\\objdata 01050000"):
        text = "{\\rtf1 " + _blob_text(group, png) + "}"
        out = g017.gen_decoded_blob(make_check_context(F.RTF, models={TEXT: TextView(text=text)}))
        assert out.status is CheckStatus.PASSED, group
    # the same hex outside a native group is still decoded (medium, neutral title)
    text = "{\\rtf1 {\\*\\malscope " + png.hex() + "}}"
    out = g017.gen_decoded_blob(make_check_context(F.RTF, models={TEXT: TextView(text=text)}))
    assert out.status is CheckStatus.HIT
    assert out.drafts[0].title == g017.MEDIUM_TITLE  # ANL-22


def test_anl06_binary_containers_and_data_results_do_not_hit() -> None:
    noise = base64.b64encode(bytes(range(256)) * 12).decode()
    view = {TEXT: TextView(text=noise)}
    zipped = g017.gen_decoded_blob(make_check_context(F.ZIP, models=view))
    assert zipped.status is CheckStatus.PASSED
    plain = g017.gen_decoded_blob(make_check_context(F.TEXT, models=view))
    assert plain.status is CheckStatus.PASSED  # decodes to "data"


def test_anl06_native_decoder_children_are_not_counted() -> None:
    kid = ChildSummary(
        artifact_id="A-0002",
        sha256="0" * 64,
        real_type=F.PE_EXE,
        size=10,
        name_display="invoice.exe",
        extraction=ExtractionRecord(
            extractor="pdf_embedded",
            extractor_version="1",
            location=Location(kind=LocationKind.PDF_OBJECT),
            decode_chain=("flatedecode",),
        ),
    )
    out = g017.gen_decoded_blob(
        make_check_context(F.PDF, models={TEXT: TextView(text="")}, children=(kid,))
    )
    assert out.status is CheckStatus.PASSED


def test_anl09_hta_own_tag_is_not_polyglot() -> None:
    data = b"<html><head><hta:application id='x'/></head></html>"
    out = g007.gen_polyglot(make_check_context(F.HTA, data))
    assert out.status is CheckStatus.PASSED


def _pe_at(offset: int) -> bytes:
    import struct

    dos = bytearray(b"MZ" + b"\x00" * 0x3A + struct.pack("<I", 0x80))
    dos += b"\x00" * (0x80 - len(dos))
    return b"\x00" * offset + bytes(dos) + b"PE\x00\x00" + b"\x4c\x01" + b"\x00" * 58


def test_anl11_gen009_pe_inside_child_is_reported_by_the_child() -> None:
    data = b"\x89PNG" + b"\x00" * 63 + _pe_at(200)
    trailing = ChildSummary(
        artifact_id="A-0002",
        sha256="1" * 64,
        real_type=F.UNKNOWN,
        size=len(data) - 67,
        name_display="<trailing@67>",
        extraction=ExtractionRecord(
            extractor="trailing",
            extractor_version="1",
            location=Location(kind=LocationKind.TRAILING_DATA, offset=67, length=len(data) - 67),
        ),
    )
    parent = g009.gen_embedded_pe(make_check_context(F.IMAGE, data, children=(trailing,)))
    assert parent.status is CheckStatus.PASSED
    alone = g009.gen_embedded_pe(make_check_context(F.IMAGE, data))
    assert alone.status is CheckStatus.HIT
