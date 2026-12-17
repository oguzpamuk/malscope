"""Byte-level tests: WP-2 builders -> WP-2 stdlib analyzers (OLE/OOXML) -> OFF checks."""

from __future__ import annotations

from tests.checks.scr._wp4 import analyzed_ctx, check_outcome
from tests.fixtures.builders import ole, ooxml

from malscope.checks.off import (
    off_001_vba_project as o1,
)
from malscope.checks.off import (
    off_002_autoexec_macro as o2,
)
from malscope.checks.off import (
    off_003_macro_command_exec as o3,
)
from malscope.checks.off import (
    off_008_xlm_macro_sheet as o8,
)
from malscope.checks.off import (
    off_009_remote_template as o9,
)
from malscope.checks.off import (
    off_010_dangerous_scheme as o10,
)
from malscope.checks.off import (
    off_011_external_relationships as o11,
)
from malscope.checks.off import (
    off_012_dde_field as o12,
)
from malscope.checks.off import (
    off_013_embedded_package as o13,
)
from malscope.checks.off import (
    off_014_equation_editor as o14,
)
from malscope.checks.off import (
    off_016_encrypted_document as o16,
)
from malscope.checks.off import (
    off_017_hidden_sheets as o17,
)
from malscope.core.enums import Severity as Sev
from malscope.core.filetypes import FileType as T
from malscope.core.modelkeys import OLE, OOXML

AUTO = (
    'Sub AutoOpen()\n  MsgBox "malscope-test"\nEnd Sub\n'
    'Private Sub NeverCalled()\n  Shell "malscope-test.invalid.exe"\nEnd Sub\n'
)


def oc(data: bytes):  # type: ignore[no-untyped-def]
    return analyzed_ctx(T.OLE_OFFICE, data, (OLE,))


def ox(data: bytes):  # type: ignore[no-untyped-def]
    return analyzed_ctx(T.OOXML, data, (OOXML,))


def test_ole_doc_macro() -> None:
    data = ole.make_ole_doc(vba_modules={"ThisDocument": AUTO})
    check_outcome(o1.off_vba_project, oc(data), Sev.MEDIUM)
    check_outcome(o2.off_autoexec_macro, oc(data), Sev.HIGH)
    check_outcome(o3.off_macro_command_exec, oc(data), Sev.HIGH)
    plain = ole.make_ole_doc()
    check_outcome(o1.off_vba_project, oc(plain), None)
    check_outcome(o2.off_autoexec_macro, oc(plain), None)


def test_ole_encrypted_and_xls() -> None:
    check_outcome(
        o16.off_encrypted_document, oc(ole.make_ole_doc(encrypted_package=True)), Sev.MEDIUM
    )
    xls = ole.make_ole_xls([("Sheet1", 0, 0), ("Macro1", 1, 2)], auto_open=True)
    check_outcome(o8.off_xlm_macro_sheet, oc(xls), Sev.HIGH)
    check_outcome(o17.off_hidden_sheets, oc(xls), Sev.MEDIUM)
    check_outcome(o17.off_hidden_sheets, oc(ole.make_ole_xls([("Sheet1", 0, 0)])), None)


def test_ole_package_and_equation() -> None:
    check_outcome(
        o13.off_embedded_package,
        oc(ole.make_ole_package_object("test.exe", b"MALSCOPE-TEST-PAYLOAD")),
        Sev.HIGH,
    )
    check_outcome(
        o14.off_equation_editor, oc(ole.make_equation_object()), Sev.HIGH
    )  # 28-byte native: base selection
    check_outcome(
        o14.off_equation_editor, oc(ole.make_equation_object(b"\x1c\x00" + b"A" * 62)), Sev.CRITICAL
    )


def test_ooxml_relationships_and_dde() -> None:
    tpl = ooxml.make_ooxml("docx", remote_template="http://template.example.invalid/t.dotm")
    check_outcome(o9.off_remote_template, ox(tpl), Sev.HIGH)
    check_outcome(o11.off_external_relationships, ox(tpl), Sev.LOW)
    fol = ooxml.make_ooxml(
        "docx",
        external_rels=[("word/document.xml", "oleObject", "mhtml:http://x.example.invalid/!x")],
    )
    check_outcome(o10.off_dangerous_scheme, ox(fol), Sev.CRITICAL)
    check_outcome(
        o12.off_dde_field,
        ox(ooxml.make_ooxml("docx", dde="DDEAUTO malscope-test.invalid.exe")),
        Sev.HIGH,
    )
    clean = ooxml.make_ooxml("docx")
    for fn in (
        o9.off_remote_template,
        o10.off_dangerous_scheme,
        o11.off_external_relationships,
        o12.off_dde_field,
    ):
        check_outcome(fn, ox(clean), None)


def test_ooxml_macros() -> None:
    docm = ooxml.make_ooxml("docm", vba_modules={"Module1": AUTO})
    check_outcome(o1.off_vba_project, ox(docm), Sev.MEDIUM)
    check_outcome(o2.off_autoexec_macro, ox(docm), Sev.HIGH)
    xlsm = ooxml.make_ooxml("xlsm", macrosheet=True, auto_open_name=True, hidden_sheets=["Data"])
    check_outcome(o8.off_xlm_macro_sheet, ox(xlsm), Sev.HIGH)
    check_outcome(o17.off_hidden_sheets, ox(xlsm), Sev.MEDIUM)  # builder writes veryHidden
