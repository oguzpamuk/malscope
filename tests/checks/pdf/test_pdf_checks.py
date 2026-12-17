"""Model-level tests for PDF-001..010, 012."""

from __future__ import annotations

from dataclasses import replace

from tests.checks.scr._wp4 import check_outcome, child, text_ctx

from malscope.checks.pdf import (
    pdf_001_javascript as p1,
)
from malscope.checks.pdf import (
    pdf_002_open_action as p2,
)
from malscope.checks.pdf import (
    pdf_003_launch_action as p3,
)
from malscope.checks.pdf import (
    pdf_004_embedded_file as p4,
)
from malscope.checks.pdf import (
    pdf_005_external_actions as p5,
)
from malscope.checks.pdf import (
    pdf_006_rare_features as p6,
)
from malscope.checks.pdf import (
    pdf_007_name_obfuscation as p7,
)
from malscope.checks.pdf import (
    pdf_008_header_eof_anomaly as p8,
)
from malscope.checks.pdf import (
    pdf_009_filter_chain as p9,
)
from malscope.checks.pdf import (
    pdf_010_js_exploit as p10,
)
from malscope.checks.pdf import (
    pdf_012_encrypted as p12,
)
from malscope.core.enums import Severity as Sev
from malscope.core.filetypes import FileType as T
from malscope.core.modelkeys import PDF
from malscope.core.parsed import PdfModel, PdfObject
from malscope.testing import make_check_context

PDF0 = PdfModel(
    version="1.7",
    header_offset=0,
    eof_count=1,
    objects=(),
    keyword_counts={},
    encrypted=False,
    open_action_types=(),
    javascript_sources=(),
    uris=(),
    embedded_files=(),
)


def obj(i: int, names: tuple[str, ...] = (), d: str = "", **kw):  # type: ignore[no-untyped-def]
    base = dict(
        obj_id=i,
        generation=0,
        offset=10 * i,
        names=names,
        raw_names=names,
        filters=(),
        stream_offset=None,
        stream_length=0,
        dictionary_text=d,
    )
    base.update(kw)
    return PdfObject(**base)  # type: ignore[arg-type]


def ctx(m: PdfModel, data: bytes = b"", **kw):  # type: ignore[no-untyped-def]
    return make_check_context(T.PDF, data, models={PDF: m}, **kw)


def test_pdf001() -> None:
    js = replace(
        PDF0, keyword_counts={"/JS": 1}, javascript_sources=((5, "app.alert('malscope-test')"),)
    )
    check_outcome(p1.pdf_javascript, ctx(js), Sev.MEDIUM)
    bad = replace(js, javascript_sources=((5, "eval(unescape(x)); eval(y)"),))
    check_outcome(p1.pdf_javascript, ctx(bad), Sev.HIGH)
    two = replace(js, javascript_sources=((5, "eval(x); eval(y)"),))
    check_outcome(p1.pdf_javascript, ctx(two), Sev.MEDIUM)
    check_outcome(p1.pdf_javascript, ctx(PDF0), None)


def test_pdf002() -> None:
    check_outcome(
        p2.pdf_open_action,
        ctx(replace(PDF0, keyword_counts={"/OpenAction": 1}, open_action_types=("GoTo",))),
        Sev.LOW,
    )
    check_outcome(
        p2.pdf_open_action,
        ctx(replace(PDF0, keyword_counts={"OpenAction": 1}, open_action_types=("/JavaScript",))),
        Sev.HIGH,
    )
    check_outcome(p2.pdf_open_action, ctx(PDF0), None)


def test_pdf003() -> None:
    l1 = obj(3, ("/Launch",), "<< /S /Launch /F (malscope-test.invalid.exe) /P (x) >>")
    check_outcome(p3.pdf_launch_action, ctx(replace(PDF0, objects=(l1,))), Sev.HIGH)
    l2 = obj(3, ("/Launch",), "<< /S /Launch /Win << /F (cmd.exe) /P (/c echo test) >> >>")
    check_outcome(p3.pdf_launch_action, ctx(replace(PDF0, objects=(l2,))), Sev.CRITICAL)
    check_outcome(p3.pdf_launch_action, ctx(PDF0), None)


def test_pdf004() -> None:
    check_outcome(
        p4.pdf_embedded_file, ctx(replace(PDF0, embedded_files=(("factur-x.xml", 4),))), Sev.LOW
    )
    check_outcome(
        p4.pdf_embedded_file, ctx(replace(PDF0, embedded_files=(("test.exe", 4),))), Sev.HIGH
    )
    check_outcome(
        p4.pdf_embedded_file,
        ctx(replace(PDF0, embedded_files=(("a.bin", 4),)), children=(child(T.PE_EXE),)),
        Sev.HIGH,
    )
    check_outcome(p4.pdf_embedded_file, ctx(PDF0), None)


def test_pdf005_full_page_boundary() -> None:
    page = obj(1, ("/Page",), "<< /Type /Page /MediaBox [0 0 100 100] >>")

    def link(w: int) -> PdfObject:
        return obj(2, ("/Link", "/URI"), f"<< /Subtype /Link /Rect [0 0 {w} 100] >>")

    base = replace(PDF0, keyword_counts={"/URI": 1}, uris=("https://x.example.invalid/",))
    check_outcome(p5.pdf_external_actions, ctx(replace(base, objects=(page, link(49)))), Sev.INFO)
    check_outcome(p5.pdf_external_actions, ctx(replace(base, objects=(page, link(50)))), Sev.MEDIUM)
    sub = obj(3, ("/SubmitForm",), "<< /S /SubmitForm /F (https://collect.example.invalid/p) >>")
    check_outcome(p5.pdf_external_actions, ctx(replace(base, objects=(sub,))), Sev.MEDIUM)
    check_outcome(p5.pdf_external_actions, ctx(PDF0), None)


def test_pdf006() -> None:
    check_outcome(p6.pdf_rare_features, ctx(replace(PDF0, keyword_counts={"/XFA": 1})), Sev.LOW)
    check_outcome(
        p6.pdf_rare_features,
        ctx(replace(PDF0, keyword_counts={"/JBIG2Decode": 1, "/JS": 1})),
        Sev.MEDIUM,
    )
    check_outcome(p6.pdf_rare_features, ctx(PDF0), None)


def test_pdf007() -> None:
    js = obj(1, ("/JavaScript",), raw_names=("/J#61vaScript",))
    check_outcome(p7.pdf_name_obfuscation, ctx(replace(PDF0, objects=(js,))), Sev.HIGH)
    other = obj(1, ("/Fooo",), raw_names=("/F#6Foo",))
    check_outcome(p7.pdf_name_obfuscation, ctx(replace(PDF0, objects=(other,))), Sev.MEDIUM)
    font = obj(1, ("/Arial Bold",), raw_names=("/Arial#20Bold",))
    check_outcome(p7.pdf_name_obfuscation, ctx(replace(PDF0, objects=(font,))), None)


def test_pdf008_boundaries() -> None:
    check_outcome(p8.pdf_header_eof_anomaly, ctx(replace(PDF0, eof_count=3)), None)
    check_outcome(p8.pdf_header_eof_anomaly, ctx(replace(PDF0, eof_count=4)), Sev.LOW)
    check_outcome(
        p8.pdf_header_eof_anomaly,
        ctx(replace(PDF0, eof_count=4, keyword_counts={"/ByteRange": 1})),
        None,
    )
    check_outcome(p8.pdf_header_eof_anomaly, ctx(replace(PDF0, bytes_after_last_eof=1023)), None)
    check_outcome(
        p8.pdf_header_eof_anomaly,
        ctx(replace(PDF0, bytes_after_last_eof=1024), data=b"x" * 2000),
        Sev.LOW,
    )
    check_outcome(
        p8.pdf_header_eof_anomaly,
        ctx(replace(PDF0, header_offset=8), data=b"MZ\x90\x00junk%PDF-1.7"),
        Sev.MEDIUM,
    )


def test_pdf009() -> None:
    deep = obj(5, (), filters=("/FlateDecode", "/ASCIIHexDecode", "/ASCII85Decode"))
    check_outcome(p9.pdf_filter_chain, ctx(replace(PDF0, objects=(deep,))), Sev.LOW)
    check_outcome(
        p9.pdf_filter_chain,
        ctx(replace(PDF0, objects=(deep,), javascript_sources=((5, "x"),))),
        Sev.MEDIUM,
    )
    two = obj(5, (), filters=("/FlateDecode", "/ASCIIHexDecode"))
    check_outcome(p9.pdf_filter_chain, ctx(replace(PDF0, objects=(two,))), None)
    hidden = obj(6, ("/JS",), in_object_stream=True)
    check_outcome(p9.pdf_filter_chain, ctx(replace(PDF0, objects=(hidden,))), Sev.LOW)


def test_pdf010() -> None:
    check_outcome(
        p10.pdf_js_exploit, text_ctx(T.PDF_JS, 'var s = unescape("%u0c0c%u0c0c");'), Sev.HIGH
    )
    check_outcome(p10.pdf_js_exploit, text_ctx(T.PDF_JS, "app.alert('malscope-test')"), None)


def test_pdf012() -> None:
    check_outcome(
        p12.pdf_encrypted,
        ctx(replace(PDF0, encrypted=True, decrypted=True, keyword_counts={"/JS": 1})),
        Sev.LOW,
    )
    check_outcome(
        p12.pdf_encrypted, ctx(replace(PDF0, encrypted=True, keyword_counts={"/JS": 1})), Sev.MEDIUM
    )
    check_outcome(p12.pdf_encrypted, ctx(PDF0), None)
