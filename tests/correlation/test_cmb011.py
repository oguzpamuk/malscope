"""CMB-011: PDF auto action + launch primitive + executable embedded file (ANALYST_REVIEW S6)."""

from __future__ import annotations

from dataclasses import replace

from tests.correlation.test_cmb import assert_combo, build

from malscope.core.enums import CheckScope, CheckStatus, Severity
from malscope.core.filetypes import FileType as T
from malscope.correlation import cmb_011_pdf_autolaunch_executable as c11

FN = c11.cmb_pdf_autolaunch_executable
PDF = [
    ("A-0001", T.PDF, None, False),
    ("A-0002", T.PDF_JS, "A-0001", False),
    ("A-0003", T.PE_EXE, "A-0001", True),
]


def test_spec() -> None:
    spec = FN.__malscope_spec__  # type: ignore[attr-defined]
    assert spec.scope is CheckScope.CORRELATION and spec.default_severity is Severity.CRITICAL
    assert spec.rule_ref == "11.3/capability/autoexec_doc"


def test_launch_action_combo() -> None:
    assert_combo(
        FN,
        PDF,
        [
            ("PDF-002", "A-0001", Severity.HIGH),
            ("PDF-003", "A-0001", Severity.HIGH),
            ("PDF-004", "A-0001", Severity.HIGH),
        ],
    )


def test_export_data_object_launch_in_js_child() -> None:
    findings = [
        ("PDF-002", "A-0001", Severity.HIGH),
        ("PDF-010", "A-0002", Severity.HIGH),
        ("PDF-004", "A-0001", Severity.HIGH),
    ]
    ctx = build(PDF, findings)
    js = next(f for f in ctx.findings if f.check_id == "PDF-010")
    launch_ev = replace(js.evidence[0], value="this.exportDataObject({cName: 'a.exe', nLaunch: 2")
    ctx = replace(
        ctx,
        findings=tuple(replace(f, evidence=(launch_ev,)) if f is js else f for f in ctx.findings),
    )
    assert FN(ctx).status is CheckStatus.HIT
    # a heap-spray PDF-010 without the launch primitive is not enough
    assert FN(build(PDF, findings)).status is CheckStatus.PASSED


def test_needs_executable_attachment() -> None:
    no_exec = [PDF[0], PDF[1], ("A-0003", T.TEXT, "A-0001", True)]
    findings = [
        ("PDF-002", "A-0001", Severity.HIGH),
        ("PDF-003", "A-0001", Severity.HIGH),
        ("PDF-004", "A-0001", Severity.MEDIUM),
    ]
    assert FN(build(no_exec, findings)).status is CheckStatus.PASSED
