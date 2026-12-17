"""OFF/PDF/ARC/ELF regressions from docs/review/ANALYST_REVIEW.md (ANL-10, 11, 22, 25, 27, 30)."""

from __future__ import annotations

from dataclasses import replace

import pytest
from tests.checks.scr._wp4 import check_outcome, text_ctx

from malscope.checks.arc import arc_001_path_traversal as a1
from malscope.checks.arc import arc_003_executable_content as a3
from malscope.checks.arc import arc_005_zip_bomb as a5
from malscope.checks.elf import elf_004_ld_preload_rootkit as e4
from malscope.checks.off import off_001_vba_project as o1
from malscope.checks.off import off_002_autoexec_macro as o2
from malscope.checks.off import off_008_xlm_macro_sheet as o8
from malscope.checks.off import off_014_equation_editor as o14
from malscope.checks.off import off_016_encrypted_document as o16
from malscope.checks.off import off_017_hidden_sheets as o17
from malscope.checks.pdf import pdf_010_js_exploit as p10
from malscope.core.enums import LocationKind
from malscope.core.enums import Severity as Sev
from malscope.core.errors import SkipCheck
from malscope.core.filetypes import FileType as T
from malscope.core.modelkeys import OLE
from malscope.core.models import ExtractionRecord, Location
from malscope.core.parsed import OfficeSheet, OleModel, OleStream
from malscope.testing import make_check_context

OLE0 = OleModel(streams=(), root_clsid=None, has_vba=False, vba_modules=(), is_encrypted=False)
EQ = "{0002CE02-0000-0000-C000-000000000046}"


def _ole(model: OleModel, *, extractor: str | None = None):  # type: ignore[no-untyped-def]
    ctx = make_check_context(T.OLE_OFFICE, b"", models={OLE: model})
    if extractor is not None:
        record = ExtractionRecord(extractor, "1", Location(kind=LocationKind.RTF_OBJECT))
        ctx.node = replace(ctx.node, extraction=record)
    return ctx


def test_anl10_encrypted_document_skips_dependent_checks() -> None:
    enc = replace(OLE0, is_encrypted=True)
    with pytest.raises(SkipCheck) as info:
        o17.off_hidden_sheets(_ole(enc))
    assert info.value.reason.value == "encrypted"
    # OFF-016 itself still reports the encryption
    check_outcome(o16.off_encrypted_document, _ole(enc), Sev.MEDIUM)
    # a document decrypted with a known password is analysed normally
    check_outcome(o17.off_hidden_sheets, _ole(replace(enc, decrypted_with="VelvetSweatshop")), None)


def test_s7_xlm_full_hidden_autorun_is_critical() -> None:
    sheet = OfficeSheet("Macro1", "macrosheet", "veryHidden")
    full = replace(
        OLE0,
        sheets=(sheet,),
        defined_names=("_xlnm.Auto_Open",),
        macro_formulas=('=EXEC("malscope-test.invalid.exe")',),
    )
    out = check_outcome(o8.off_xlm_macro_sheet, _ole(full), Sev.CRITICAL)
    assert "veryHidden" in (out.drafts[0].severity_reason or "")
    visible = replace(full, sheets=(replace(sheet, state="visible"),))
    check_outcome(o8.off_xlm_macro_sheet, _ole(visible), Sev.HIGH)
    no_formula = replace(full, macro_formulas=())
    check_outcome(o8.off_xlm_macro_sheet, _ole(no_formula), Sev.HIGH)


def test_anl11_equation_object_from_rtf_is_reported_by_the_rtf() -> None:
    eq = replace(OLE0, root_clsid=EQ, streams=(OleStream("Equation Native", 28),))
    check_outcome(o14.off_equation_editor, _ole(eq, extractor="rtf_objects"), None)
    # stand-alone OLE (or one not recognisable from the RTF record) still reports
    check_outcome(o14.off_equation_editor, _ole(eq), Sev.HIGH)
    stream_only = replace(eq, root_clsid=None)
    check_outcome(o14.off_equation_editor, _ole(stream_only, extractor="rtf_objects"), Sev.HIGH)


def test_anl22_pdf010_title_names_the_launch_technique() -> None:
    js = "this.exportDataObject({cName: 'invoice.exe', nLaunch: 2});"
    out = check_outcome(p10.pdf_js_exploit, text_ctx(T.PDF_JS, js), Sev.HIGH)
    assert out.drafts[0].title == p10.LAUNCH_TITLE
    spray = js + "\nvar s = unescape('%u0c0c%u0c0c');"
    out = check_outcome(p10.pdf_js_exploit, text_ctx(T.PDF_JS, spray), Sev.HIGH)
    assert out.drafts[0].title is None


def test_anl30_attack_mappings() -> None:
    def attack(fn):  # type: ignore[no-untyped-def]
        return fn.__malscope_spec__.attack

    assert attack(o1.off_vba_project) == ("T1059.005",)
    assert attack(o2.off_autoexec_macro) == ("T1204.002", "T1059.005")
    assert "T1499.004" not in attack(a5.arc_zip_bomb)
    assert "T1553.005" not in attack(a3.arc_executable_content)


def test_s8_s9_score_metadata() -> None:
    assert e4.elf_ld_preload_rootkit.__malscope_spec__.score_points == 20
    assert a1.arc_path_traversal.__malscope_spec__.rule_ref == "11.3/delivery/archive_exploit"
