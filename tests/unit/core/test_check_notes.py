"""ANL-21 / ANL-16 contract additions: severity rationale, FP note, requires_settings."""

from __future__ import annotations

import argparse

from malscope.cli.commands.checks import _show, load_check_metadata
from malscope.core.check import docstring_notes
from malscope.core.enums import CheckStatus, Severity
from malscope.core.filetypes import FileType
from malscope.core.registry import CHECK_PACKAGES, DEFAULT_REGISTRY, discover_modules
from malscope.pipeline.engine import CheckEngine  # noqa: F401  (import check)

DOC = """XXX-001: Example.

Why: attackers do this (CL 1.1).

Severity: high.

FP: low - rare in
corporate software.
"""


def test_docstring_notes_parses_sections() -> None:
    rationale, fp = docstring_notes(DOC)
    assert rationale == "high - attackers do this (CL 1.1)."
    assert fp == "low - rare in corporate software."
    assert docstring_notes(None) == (None, None)


def test_every_critical_and_high_check_has_rationale_and_fp_note() -> None:
    load_check_metadata()  # imports the built-in check and correlation packages
    builtin = [
        c.spec
        for c in DEFAULT_REGISTRY.all()
        if c.module.startswith(("malscope.checks.", "malscope.correlation."))
    ]
    strong = [s for s in builtin if s.default_severity.rank >= Severity.HIGH.rank]
    assert len(strong) > 50
    missing = [s.id for s in strong if not (s.severity_rationale and s.fp_note)]
    assert missing == []


def test_checks_show_prints_rationale_and_fp(capsys) -> None:  # type: ignore[no-untyped-def]
    assert _show(argparse.Namespace(check="OFF-002", format="text")) == 0
    out = capsys.readouterr().out
    assert "Severity rationale  : high" in out and "FP note" in out and "Workbook_Open" in out


def test_gen020_needs_configured_rules() -> None:
    discover_modules(CHECK_PACKAGES)
    spec = DEFAULT_REGISTRY.get("GEN-020").spec
    assert spec.requires_settings == ("yara_rule_dirs",)
    assert spec.applies(FileType.TEXT, is_root=True)
    assert CheckStatus.NOT_APPLICABLE.value == "not_applicable"
