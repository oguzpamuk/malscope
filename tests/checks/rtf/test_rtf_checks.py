"""Model-level tests for RTF-001..004."""

from __future__ import annotations

from dataclasses import replace

from tests.checks.scr._wp4 import check_outcome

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
from malscope.core.modelkeys import OLE, RTF
from malscope.core.parsed import OleModel, RtfModel, RtfObject
from malscope.testing import make_check_context

RTF0 = RtfModel(objects=(), template=None, header_variant="rtf1", max_group_depth=3)
OBJ = RtfObject(0, "Excel.Sheet.8", False, 10, 100)


def ctx(m: RtfModel):  # type: ignore[no-untyped-def]
    return make_check_context(T.RTF, b"", models={RTF: m})


def test_rtf001() -> None:
    out = check_outcome(
        r1.rtf_embedded_object,
        ctx(replace(RTF0, objects=(replace(OBJ, objupdate=True),))),
        Sev.MEDIUM,
    )
    assert out.drafts[0].detail
    check_outcome(r1.rtf_embedded_object, ctx(RTF0), None)


def test_rtf002() -> None:
    check_outcome(
        r2.rtf_remote_template,
        ctx(replace(RTF0, template="http://t.example.invalid/a.dotm")),
        Sev.HIGH,
    )
    check_outcome(r2.rtf_remote_template, ctx(replace(RTF0, template="Normal.dotm")), None)


def test_rtf003() -> None:
    url = replace(
        OBJ,
        moniker_clsids=("{79EAC9E0-BAF9-11CE-8C82-00AA004BA90B}",),
        urls=("http://x.example.invalid/a.hta",),
    )
    check_outcome(r3.rtf_ole2link_moniker, ctx(replace(RTF0, objects=(url,))), Sev.CRITICAL)
    check_outcome(
        r3.rtf_ole2link_moniker,
        ctx(replace(RTF0, objects=(replace(OBJ, class_name="OLE2Link"),))),
        Sev.CRITICAL,
    )
    fm = replace(OBJ, moniker_clsids=("{00000303-0000-0000-C000-000000000046}",))
    check_outcome(
        r3.rtf_ole2link_moniker, ctx(replace(RTF0, objects=(fm,))), None
    )  # file moniker w/o http
    ole = OleModel(
        streams=(),
        root_clsid=None,
        has_vba=False,
        vba_modules=(),
        is_encrypted=False,
        moniker_urls=(("{79eac9e0-baf9-11ce-8c82-00aa004ba90b}", "http://x.example.invalid/a"),),
    )
    check_outcome(
        r3.rtf_ole2link_moniker,
        make_check_context(T.OLE_OFFICE, b"", models={OLE: ole}),
        Sev.CRITICAL,
    )


def test_rtf004_boundary() -> None:
    one = replace(RTF0, header_variant="rt")
    check_outcome(r4.rtf_structure_obfuscation, ctx(one), None)
    two = replace(one, objects=(replace(OBJ, hex_noise=20),))
    check_outcome(r4.rtf_structure_obfuscation, ctx(two), Sev.MEDIUM)
    check_outcome(
        r4.rtf_structure_obfuscation, ctx(replace(RTF0, max_group_depth=99, bin_count=1)), None
    )
    check_outcome(
        r4.rtf_structure_obfuscation,
        ctx(replace(RTF0, max_group_depth=100, bin_count=1)),
        Sev.MEDIUM,
    )
    check_outcome(
        r4.rtf_structure_obfuscation,
        ctx(replace(RTF0, control_word_total=10, unknown_control_words=3, bin_count=1)),
        Sev.MEDIUM,
    )
