"""OLE/CFB, MS-OVBA, OOXML, RTF, PDF analyzers: correct / corrupt / truncated / limit."""

from __future__ import annotations

import pytest
from tests.fixtures.builders import ole, ooxml, pdf, rtf

from malscope.analyzers._cfb import Cfb
from malscope.analyzers._ovba import ovba_decompress, parse_dir_stream
from malscope.analyzers.builtin import analyze_bytes
from malscope.analyzers.pdf import is_binary_stream, normalize_name
from malscope.analyzers.text import printable_runs
from malscope.core.errors import ParseFailed
from malscope.core.filetypes import FileType as F
from malscope.core.modelkeys import OLE, OOXML, PDF, RTF, TEXT
from malscope.safety.limits import Limits

VBA = 'Sub AutoOpen()\n  MsgBox "malscope-test"\nEnd Sub\n'


@pytest.mark.parametrize(
    "data", [b"", b"a", b"abcabcabcabcabc", VBA.encode() * 300, bytes(range(256)) * 40]
)
def test_ovba_roundtrip(data: bytes):
    assert ovba_decompress(ole.ovba_compress(data)) == data


def test_ovba_rejects_garbage_and_bombs():
    with pytest.raises(ValueError):
        ovba_decompress(b"\x02abc")
    with pytest.raises(ValueError):
        ovba_decompress(ole.ovba_compress(b"\x00" * 50_000), max_out=1000)
    assert parse_dir_stream(b"\x01\x00").modules == ()


def test_ole_doc_full():
    data = ole.make_ole_doc(
        vba_modules={"Module1": VBA, "ThisDocument": "Sub Document_Open()\nEnd Sub"},
        summary={2: "Invoice", 4: "tester"},
        extra_streams={
            "ObjectPool/_1/\x01Ole10Native": ole.make_ole10native("test.exe", b"MZ" * 10),
            "ObjectPool/_1/\x01CompObj": ole.make_compobj("Package"),
            "ObjectPool/_2/\x01Ole": b"\x01\x00\x00\x02"
            + ole.guid_bytes("{79EAC9E0-BAF9-11CE-8C82-00AA004BA90B}")
            + "http://x.example.invalid/a".encode("utf-16-le")
            + b"\x00\x00",
        },
        storage_clsids={"ObjectPool/_1": ole.CLSID_EQUATION3},
        pcode_size=200,
    )
    m = analyze_bytes(OLE, data)
    assert m.has_vba and {v.name for v in m.vba_modules} == {"Module1", "ThisDocument"}
    assert "AutoOpen" in next(v.code for v in m.vba_modules if v.name == "Module1")
    assert m.root_clsid == ole.CLSID_WORD_DOC and not m.is_encrypted
    assert m.metadata["author"] == "tester" and m.metadata["title"] == "Invoice"
    assert m.native_objects[0].filename == "test.exe" and m.native_objects[0].size == 20
    assert any(s.clsid == ole.CLSID_EQUATION3 for s in m.storages) and "Package" in m.prog_ids
    assert m.moniker_urls and m.moniker_urls[0][1] == "http://x.example.invalid/a"


def test_ole_xls_sheets_and_encryption():
    m = analyze_bytes(
        OLE,
        ole.make_ole_xls([("S", 0, 0), ("M", 1, 2), ("H", 0, 1)], auto_open=True, filepass=True),
    )
    assert [(s.name, s.kind, s.state) for s in m.sheets] == [
        ("S", "worksheet", "visible"),
        ("M", "macrosheet", "veryHidden"),
        ("H", "worksheet", "hidden"),
    ]
    assert m.defined_names == ("_xlnm.Auto_Open",) and m.is_encrypted
    assert analyze_bytes(OLE, ole.make_ole_doc(encrypted_package=True)).is_encrypted


def test_large_stream_uses_regular_fat():
    big = bytes(range(256)) * 64
    cfb = Cfb.parse(ole.make_cfb({"Big": big, "Small": b"s" * 100}))
    entry = cfb.find("big")
    assert entry is not None and cfb.read(entry) == big


@pytest.mark.security
def test_ole_fat_cycle_detected():  # ST-14
    m = analyze_bytes(OLE, ole.make_cfb_with_fat_cycle())
    assert any(d.startswith("fat_loop") for d in m.defects)


@pytest.mark.parametrize("cut", [100, 512, 1024])
def test_ole_truncated(cut: int):
    with pytest.raises(ParseFailed):
        analyze_bytes(OLE, ole.make_ole_doc()[:cut], type_hint=F.OLE_OFFICE)


def test_ooxml_docm_full():
    data = ooxml.make_ooxml(
        "docm",
        vba_modules={"M": VBA},
        remote_template="http://template.example.invalid/t.dotm",
        dde="DDEAUTO malscope-test.invalid.exe",
        core_props={"creator": "x", "lastModifiedBy": "y"},
        external_rels=[("word/document.xml", "oleObject", "mhtml:http://x.example.invalid/!x")],
        embeddings={"oleObject1.bin": ole.make_ole_package_object("a.exe", b"MZ")},
    )
    m = analyze_bytes(OOXML, data)
    assert m.subtype == "docm" and m.has_vba_project and m.vba_modules[0].name == "M"
    ext = [r for r in m.relationships if r.external]
    assert {r.target for r in ext} == {
        "http://template.example.invalid/t.dotm",
        "mhtml:http://x.example.invalid/!x",
    }
    tpl = next(r for r in ext if r.rel_type.endswith("attachedTemplate"))
    assert tpl.source_part == "word/settings.xml"
    assert m.field_codes == ("DDEAUTO malscope-test.invalid.exe",)
    assert m.metadata["creator"] == "x" and m.content_types["*.bin"]
    assert "word/embeddings/oleObject1.bin" in m.parts


def test_ooxml_workbook():
    m = analyze_bytes(
        OOXML, ooxml.make_ooxml("xlsm", hidden_sheets=["H"], macrosheet=True, auto_open_name=True)
    )
    kinds = {s.name: (s.kind, s.state) for s in m.sheets}
    assert kinds["Macro1"] == ("macrosheet", "hidden") and kinds["H"] == ("worksheet", "veryHidden")
    assert m.defined_names == ("_xlnm.Auto_Open",) and m.macro_formulas[0].startswith("EXEC(")
    assert set(m.hidden_sheets) == {"H", "Macro1"}


@pytest.mark.security
def test_ooxml_xxe_part_listed_not_parsed():  # ST-18
    m = analyze_bytes(OOXML, ooxml.make_ooxml("docx", xxe_part="word/document.xml"))
    assert m.xml_with_dtd == ("word/document.xml",)


def test_ooxml_entry_limit():
    data = ooxml.make_ooxml("docx")
    with pytest.raises(ParseFailed):
        analyze_bytes(OOXML, data, limits=Limits(max_archive_entries_listed=2))


def test_rtf_objects_and_fields():
    url = "http://x.example.invalid/a.hta".encode("utf-16-le")
    data = rtf.make_rtf(
        objects=[
            rtf.RtfObjectSpec("Equation.3", ole.make_equation_object(), size=(2180, 300)),
            rtf.RtfObjectSpec(
                "OLE2Link", rtf.URL_MONIKER_CLSID + url, hex_noise=True, objtype="objautlink"
            ),
            rtf.RtfObjectSpec("Package", ole.make_ole10native("t.exe", b"MZ")[4:]),
        ],
        template="http://t.example.invalid/x.dotm",
        fldinst="DDEAUTO c:\\\\x",
        header="{\\rt",
        bin_data=b"\x00" * 10,
    )
    m = analyze_bytes(RTF, data)
    eq, link, pkg = m.objects
    assert eq.objclass == "Equation.3" and eq.clsid == ole.CLSID_EQUATION3 and eq.objupdate
    assert data[eq.offset : eq.offset + 7] == b"\\object" and eq.data_size > 0
    assert (
        link.autolink and link.urls == ("http://x.example.invalid/a.hta",) and link.hex_noise > 20
    )
    assert link.moniker_clsids == ("{79EAC9E0-BAF9-11CE-8C82-00AA004BA90B}",)
    assert pkg.native_filename == "t.exe" and pkg.class_name == "Package"
    assert m.template == "http://t.example.invalid/x.dotm" and m.header_variant == "rt"
    assert m.field_instructions and m.bin_count == 1 and m.control_word_total > 10


@pytest.mark.security
def test_rtf_deep_groups():  # ST-16
    m = analyze_bytes(RTF, rtf.make_rtf(deep_groups=100_000))
    assert m.max_group_depth > 100_000 - 1


def test_rtf_not_rtf():
    with pytest.raises(ParseFailed):
        analyze_bytes(RTF, b"hello", type_hint=F.RTF)


def test_pdf_full():
    data = pdf.make_pdf(
        open_action_js="app.alert('malscope-test')",
        javascript="var s = unescape('%u0c0c');",
        launch=("malscope-test.invalid.exe", "/c echo"),
        uris=["http://x.example.invalid/a"],
        embedded_files=[("test.exe", b"MZ")],
        obfuscate_names=True,
        extra_updates=3,
        trailing=b"Z" * 2000,
        header_prefix=b"junk",
    )
    m = analyze_bytes(PDF, data)
    assert m.version == "1.7" and m.header_offset == 4 and m.eof_count == 4
    assert m.bytes_after_last_eof == 2000
    assert set(m.open_action_types) == {"/JavaScript", "/Launch"}
    assert [js for _, js in m.javascript_sources] == [
        "app.alert('malscope-test')",
        "var s = unescape('%u0c0c');",
    ]
    assert m.uris == ("http://x.example.invalid/a",) and m.embedded_files[0][0] == "test.exe"
    assert m.keyword_counts["/JavaScript"] >= 2 and not m.encrypted and m.defects == ()
    assert any(r != n for o in m.objects for r, n in zip(o.raw_names, o.names, strict=True))


def test_pdf_objstm_and_encryption():
    m = analyze_bytes(PDF, pdf.make_objstm_pdf())
    inner = [o for o in m.objects if o.in_object_stream]
    assert inner and "/OpenAction" in inner[0].names and m.javascript_sources
    assert analyze_bytes(PDF, pdf.make_pdf(encrypt=True)).encrypted


@pytest.mark.security
def test_pdf_loops_chains_and_lies():  # ST-06, ST-12, ST-14, ST-16, ST-17
    assert "xref_prev_loop" in analyze_bytes(PDF, pdf.make_pdf(prev_loop=True)).defects
    assert any(
        d.startswith("filter_chain_too_long")
        for d in analyze_bytes(PDF, pdf.make_filter_chain_pdf(6)).defects
    )
    assert len(analyze_bytes(PDF, pdf.make_deep_array_pdf()).objects) == 1
    b = pdf.PdfBuilder()
    b.add("<< /Length 999999999 /Big " + "9" * 10000 + " >>", b"x")
    m = analyze_bytes(PDF, b.build(1))
    assert m.objects[0].stream_length == 1


def test_pdf_name_normalization_and_missing_header():
    assert normalize_name(b"/J#61vaScript") == "/JavaScript"
    assert normalize_name(b"/A#zz") == "/A#zz"
    with pytest.raises(ParseFailed):
        analyze_bytes(PDF, b"x" * 2000, type_hint=F.PDF)


def test_pdf_font_and_image_streams_keep_only_long_printable_runs():
    b = pdf.PdfBuilder()
    glyphs = b"\x01=Q{3.nB\x87\x90 hxxp://font.example.invalid/x \x00"
    font = b.add("<< /Length1 64 >>", glyphs, ("FlateDecode",))
    content = b.add("<< >>", b"BT (see c2.example.com) Tj ET", ("FlateDecode",))
    root = b.add(f"<< /Type /Catalog /X [{font} 0 R {content} 0 R] >>")
    text = analyze_bytes(TEXT, b.build(root), type_hint=F.PDF).text
    assert "3.nB" not in text and "hxxp://font.example.invalid/x" in text
    assert "c2.example.com" in text


def test_binary_stream_detection_and_printable_runs():
    assert is_binary_stream(b"<< /Length 10 /Length1 9 >>")
    assert is_binary_stream(b"<< /Type /XObject /Subtype /Image /Width 2 >>")
    assert is_binary_stream(b"<< /Subtype /Type1C >>")
    assert not is_binary_stream(b"<< /Length 10 /Filter /FlateDecode >>")
    out = printable_runs(b"ab\x00{3.nB\x01abcdefgh\x02")
    assert out == b"\n" * 9 + b"abcdefgh\n" and len(out) == 18
