"""Byte-level tests: WP-2 RTF builder -> stdlib RTF analyzer -> RTF/OFF checks."""

from __future__ import annotations

from tests.checks.scr._wp4 import analyzed_ctx, check_outcome
from tests.fixtures.builders import rtf

from malscope.checks.off import off_012_dde_field as o12
from malscope.checks.off import off_014_equation_editor as o14
from malscope.checks.rtf import (
    rtf_001_embedded_object as r1,
)
from malscope.checks.rtf import (
    rtf_002_remote_template as r2,
)
from malscope.checks.rtf import (
    rtf_003_ole2link_moniker as r3,
)
from malscope.checks.rtf import (
    rtf_004_structure_obfuscation as r4,
)
from malscope.core.enums import Severity as Sev
from malscope.core.filetypes import FileType as T
from malscope.core.modelkeys import RTF


def rc(data: bytes):  # type: ignore[no-untyped-def]
    return analyzed_ctx(T.RTF, data, (RTF,))


def test_rtf_bytes() -> None:
    eq = rtf.make_rtf(
        objects=[rtf.RtfObjectSpec(objclass="Equation.3", native=b"A" * 64, objupdate=True)]
    )
    check_outcome(r1.rtf_embedded_object, rc(eq), Sev.MEDIUM)
    check_outcome(o14.off_equation_editor, rc(eq), Sev.CRITICAL)
    check_outcome(
        r2.rtf_remote_template,
        rc(rtf.make_rtf(template="http://t.example.invalid/a.dotm")),
        Sev.HIGH,
    )
    check_outcome(
        o12.off_dde_field, rc(rtf.make_rtf(fldinst="DDEAUTO malscope-test.invalid.exe")), Sev.HIGH
    )
    link = rtf.make_rtf(
        objects=[rtf.RtfObjectSpec(objclass="OLE2Link", native=b"\x00" * 16, objtype="objautlink")]
    )
    check_outcome(r3.rtf_ole2link_moniker, rc(link), Sev.CRITICAL)
    noisy = rtf.make_rtf(
        header="{\\rt",
        objects=[rtf.RtfObjectSpec(objclass="Package", native=b"A" * 64, hex_noise=True)],
    )
    check_outcome(r4.rtf_structure_obfuscation, rc(noisy), Sev.MEDIUM)
    plain = rtf.make_rtf()
    for fn in (
        r1.rtf_embedded_object,
        r2.rtf_remote_template,
        r3.rtf_ole2link_moniker,
        r4.rtf_structure_obfuscation,
    ):
        check_outcome(fn, rc(plain), None)
