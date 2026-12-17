"""TypeDetect: CL 3.3.1 / 3.3.2 signatures, CAFEBABE, script scoring, polyglot (FR-06..10)."""

from __future__ import annotations

import pytest
from tests.fixtures.builders import elf, iso, lnk, ole, ooxml, pdf, pe, rtf, text, zip

from malscope.analyzers.typedetect import detect, xml_root_name
from malscope.analyzers.typedetect.magic import SIGNATURES
from malscope.core.context import ByteView
from malscope.core.enums import FindingConfidence
from malscope.core.filetypes import FileType as F
from malscope.safety.limits import Budget, Limits


def _detect(data: bytes, name: str = "sample.bin", hint: F | None = None):
    return detect(ByteView(data), name, hint, Budget(Limits()))


CASES = [
    (pe.make_min_pe(), F.PE_EXE, "pe32"),
    (pe.make_min_pe(is_64bit=True), F.PE_EXE, "pe32+"),
    (pe.make_min_pe(dll=True), F.PE_DLL, "pe32"),
    (pe.make_min_pe(subsystem=1), F.PE_DRIVER, "pe32"),
    (pe.make_min_dotnet(), F.DOTNET, "pe32"),
    (elf.make_min_elf(), F.ELF, None),
    (ole.make_ole_doc(), F.OLE_OFFICE, "doc"),
    (ole.make_ole_xls([("S", 0, 0)]), F.OLE_OFFICE, "xls"),
    (ole.make_vba_project_bin({"M": "x"}), F.OLE_OFFICE, "vba_project"),
    (ole.make_ole_doc(encrypted_package=True), F.OLE_OFFICE, "encrypted_ooxml"),
    (ole.make_cfb({"x": b"y"}, root_clsid="{000C1084-0000-0000-C000-000000000046}"), F.MSI, "msi"),
    (ooxml.make_ooxml("docx"), F.OOXML, "docx"),
    (ooxml.make_ooxml("docm", vba_modules={"M": "x"}), F.OOXML, "docm"),
    (ooxml.make_ooxml("xlsx"), F.OOXML, "xlsx"),
    (ooxml.make_ooxml("pptx"), F.OOXML, "pptx"),
    (zip.make_zip([("META-INF/MANIFEST.MF", b"x"), ("a/B.class", b"x")]), F.JAR, "jar"),
    (zip.make_zip([("AndroidManifest.xml", b"x"), ("classes.dex", b"x")]), F.APK, "apk"),
    (zip.make_zip([("a.txt", b"x")]), F.ZIP, None),
    (pdf.make_pdf(), F.PDF, None),
    (pdf.make_pdf(header_prefix=b"x" * 500), F.PDF, None),
    (rtf.make_rtf(), F.RTF, None),
    (rtf.make_rtf(header="{\\rt"), F.RTF, None),
    (lnk.make_lnk(), F.LNK, None),
    (zip.make_tar([("a", b"x")]), F.TAR, None),
    (zip.make_gzip(b"x"), F.GZIP, None),
    (iso.make_iso([("A.TXT", b"x")]), F.ISO, None),
    (b"Rar!\x1a\x07\x01\x00" + b"\x00" * 20, F.RAR, "rar5"),
    (b"7z\xbc\xaf\x27\x1c" + b"\x00" * 26, F.SEVEN_Z, None),
    (b"MSCF" + b"\x00" * 40, F.CAB, None),
    (bytes.fromhex("e4525c7b8cd8a74daeb15378d02996d3") + b"\x00" * 16, F.ONENOTE, None),
    (b"vhdxfile" + b"\x00" * 64, F.VHDX, None),
    (b"\x00" * 1024 + b"conectix" + b"\x00" * 504, F.VHD, None),
    (b"\xcf\xfa\xed\xfe" + b"\x00" * 28, F.MACHO, "macho64"),
    (b"\xca\xfe\xba\xbe\x00\x00\x00\x02" + b"\x00" * 40, F.MACHO, "fat"),
    (b"\xca\xfe\xba\xbe\x00\x00\x00\x41" + b"\x00" * 40, F.UNKNOWN, "java_class"),
    (text.make_png(), F.IMAGE, "png"),
    (b"\xff\xd8\xff\xe0" + b"\x00" * 20, F.IMAGE, "jpeg"),
    (text.make_html_smuggling(), F.HTML, None),
    (text.make_svg_script(), F.SVG, None),
    (text.make_hta(), F.HTA, None),
    (text.make_url_file(), F.URL, None),
    (text.make_scf(), F.SCF, None),
    (text.make_library_ms(), F.LIBRARY_MS, None),
    (text.make_msc(), F.MSC, None),
    (
        b"From: a@example.invalid\nTo: b@example.invalid\nSubject: x\nDate: today\n\nbody\n",
        F.EML,
        None,
    ),
    (b"just some plain text\nwith lines\n", F.TEXT, None),
    (b"", F.UNKNOWN, "empty"),
    (text.deterministic_bytes(4096), F.UNKNOWN, None),
]


@pytest.mark.parametrize(("data", "expected", "subtype"), CASES)
def test_detect_types(data: bytes, expected: F, subtype: str | None):
    info = _detect(data)
    assert info.real_type is expected, info
    assert info.subtype == subtype


@pytest.mark.parametrize(
    "lang", ["ps1", "vbs", "js", "bat", "sh", "py", "php", "wsf", "sct", "hta"]
)
def test_script_languages(lang: str):
    assert _detect(text.make_script(lang)).real_type.value == lang


def test_script_bom_and_extension_tiebreak():
    assert _detect(text.make_script("ps1", bom="utf-16-le")).real_type is F.PS1
    assert _detect(text.make_script("vbs", bom="utf-8")).real_type is F.VBS
    both = b'var x = 1;\nfunction a() {}\nWScript.Echo(1);\nDim y\nSet y = CreateObject("x")\n'
    assert _detect(both, "a.vbs").real_type in (F.VBS, F.JS)


def test_extension_never_decides_binary_type():
    info = _detect(pe.make_min_pe(), "invoice.pdf")
    assert info.real_type is F.PE_EXE and info.claimed_extension == ".pdf"
    assert info.confidence is FindingConfidence.HIGH


def test_type_hint_wins():
    assert _detect(b"powershell -enc AAAA", hint=F.CMDLINE).real_type is F.CMDLINE


@pytest.mark.parametrize(
    ("payload", "expected"),
    [
        (pe.make_min_pe(), F.PE_EXE),
        (elf.make_min_elf(), F.ELF),
        (zip.make_zip([("a", b"b")]), F.ZIP),
        (pdf.make_pdf(), F.PDF),
    ],
)
def test_polyglot_secondary(payload: bytes, expected: F):
    info = _detect(text.make_png(b"\x00" * 200 + payload))
    assert info.real_type is F.IMAGE
    assert any(s.type is expected and s.offset > 0 for s in info.secondary_types)


def test_polyglot_rejects_fake_mz():
    info = _detect(text.make_png(b"MZ" + b"\x00" * 100))
    assert not any(s.type is F.PE_EXE for s in info.secondary_types)


def test_magic_table_has_every_kl_row():
    ids = {s.sig_id for s in SIGNATURES}
    for required in (
        "mz",
        "elf",
        "ole2",
        "zip",
        "pdf",
        "rtf",
        "onenote",
        "lnk",
        "iso",
        "vhd",
        "vhdx",
        "rar5",
        "7z",
        "cab",
        "gzip",
        "tar",
        "png",
        "jpeg",
        "gif",
        "cafebabe",
    ):
        assert required in ids


def test_xml_root_name():
    assert xml_root_name('<?xml version="1.0"?><!-- c --><svg:svg xmlns:svg="x">') == "svg"
    assert xml_root_name("no xml") is None


def test_truncated_and_corrupt_containers():
    assert _detect(pe.make_min_pe()[:0x50]).real_type in (F.UNKNOWN, F.PE_EXE)
    corrupt_ole = ole.CFB_MAGIC + b"\x00" * 100
    assert _detect(corrupt_ole).subtype == "corrupt"
    corrupt_zip = b"PK\x03\x04" + b"\x00" * 50
    assert _detect(corrupt_zip).real_type is F.ZIP
