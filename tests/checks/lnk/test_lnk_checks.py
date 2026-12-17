"""Model-level tests for LNK-001..008 (positive, negative, boundaries)."""

from __future__ import annotations

from dataclasses import replace

from tests.checks.scr._wp4 import check_outcome, child

from malscope.checks.lnk import (
    lnk_001_lolbin_target as l1,
)
from malscope.checks.lnk import (
    lnk_002_argument_padding as l2,
)
from malscope.checks.lnk import (
    lnk_003_hidden_window as l3,
)
from malscope.checks.lnk import (
    lnk_004_icon_spoof as l4,
)
from malscope.checks.lnk import (
    lnk_005_appended_data as l5,
)
from malscope.checks.lnk import (
    lnk_006_unc_target as l6,
)
from malscope.checks.lnk import (
    lnk_007_name_mismatch as l7,
)
from malscope.checks.lnk import (
    lnk_008_builder_artifacts as l8,
)
from malscope.core.context import ScanSettings
from malscope.core.enums import LocationKind
from malscope.core.enums import Severity as Sev
from malscope.core.filetypes import FileType as T
from malscope.core.modelkeys import LNK
from malscope.core.parsed import LnkModel
from malscope.testing import make_check_context

PS = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
DOC = LnkModel(
    target_path=r"C:\Users\u\Documents\report.pdf",
    arguments=None,
    working_dir=None,
    icon_location=None,
    icon_index=0,
    show_command=1,
    name_string=None,
    relative_path=None,
    env_target=None,
    net_name=None,
    machine_id=None,
    droid_mac=None,
    structure_size=0,
    parser="stdlib",
)


def ctx(lnk: LnkModel, *, data: bytes = b"", name: str = "a.lnk", **kw):  # type: ignore[no-untyped-def]
    return make_check_context(T.LNK, data, name=name, models={LNK: lnk}, **kw)


def test_lnk001() -> None:
    check_outcome(l1.lnk_lolbin_target, ctx(replace(DOC, target_path=PS)), Sev.HIGH)
    check_outcome(l1.lnk_lolbin_target, ctx(replace(DOC, env_target="%COMSPEC%")), Sev.HIGH)
    check_outcome(l1.lnk_lolbin_target, ctx(DOC), None)


def test_lnk002_padding_boundary_and_critical() -> None:
    tail = "-w hidden -c Write-Output malscope-test"
    check_outcome(l2.lnk_argument_padding, ctx(replace(DOC, arguments=" " * 63 + tail)), None)
    check_outcome(l2.lnk_argument_padding, ctx(replace(DOC, arguments=" " * 64 + tail)), Sev.HIGH)
    check_outcome(
        l2.lnk_argument_padding,
        ctx(replace(DOC, target_path=PS, arguments="\t" * 64 + tail)),
        Sev.CRITICAL,
    )
    ratio = "a " * 130  # 260 chars, 50 % whitespace
    check_outcome(l2.lnk_argument_padding, ctx(replace(DOC, arguments=ratio)), Sev.HIGH)
    check_outcome(l2.lnk_argument_padding, ctx(replace(DOC, arguments="ab " * 90)), None)


def test_lnk003() -> None:
    check_outcome(
        l3.lnk_hidden_window, ctx(replace(DOC, target_path=PS, show_command=7)), Sev.MEDIUM
    )
    check_outcome(l3.lnk_hidden_window, ctx(replace(DOC, arguments="-w hidden -c x")), Sev.MEDIUM)
    check_outcome(l3.lnk_hidden_window, ctx(replace(DOC, show_command=7)), None)  # not a LOLBin


def test_lnk004() -> None:
    remote = replace(DOC, icon_location=r"\\203.0.113.10\icons\pdf.ico")
    check_outcome(l4.lnk_icon_spoof, ctx(remote), Sev.HIGH)
    spoof = replace(
        DOC, target_path=PS, icon_location=r"C:\Windows\System32\shell32.dll", icon_index=1
    )
    check_outcome(l4.lnk_icon_spoof, ctx(spoof), Sev.MEDIUM)
    check_outcome(l4.lnk_icon_spoof, ctx(replace(spoof, icon_index=2)), None)
    check_outcome(
        l4.lnk_icon_spoof, ctx(replace(DOC, icon_location=r"C:\x\shell32.dll", icon_index=1)), None
    )


def test_lnk005_boundary_and_escalation() -> None:
    base = replace(DOC, structure_size=100)
    check_outcome(l5.lnk_appended_data, ctx(base, data=b"L" * 163), None)  # 63 extra
    check_outcome(l5.lnk_appended_data, ctx(base, data=b"L" * 164), Sev.MEDIUM)
    check_outcome(
        l5.lnk_appended_data, ctx(base, data=b"L" * 100 + b"PK\x03\x04" + b"\0" * 60), Sev.HIGH
    )
    reader = replace(base, arguments="/c findstr /b MALSCOPE a.lnk")
    check_outcome(l5.lnk_appended_data, ctx(reader, data=b"L" * 200), Sev.HIGH)
    trailing = child(T.ZIP, kind=LocationKind.TRAILING_DATA)
    check_outcome(l5.lnk_appended_data, ctx(base, data=b"L" * 200, children=(trailing,)), Sev.HIGH)


def test_lnk006() -> None:
    check_outcome(
        l6.lnk_unc_target,
        ctx(replace(DOC, working_dir=r"\\203.0.113.10@SSL\DavWWWRoot\x")),
        Sev.HIGH,
    )
    check_outcome(
        l6.lnk_unc_target, ctx(replace(DOC, target_path=r"\\fileserver\share\a.exe")), None
    )
    allow = ScanSettings(ioc_allowlist=("corp.example",))
    check_outcome(
        l6.lnk_unc_target, ctx(replace(DOC, net_name=r"\\fs.corp.example\s"), settings=allow), None
    )


def test_lnk007() -> None:
    check_outcome(
        l7.lnk_name_mismatch, ctx(replace(DOC, target_path=PS), name="Invoice.pdf.lnk"), Sev.MEDIUM
    )
    check_outcome(
        l7.lnk_name_mismatch,
        ctx(replace(DOC, target_path=PS, name_string="Invoice.docx")),
        Sev.MEDIUM,
    )
    check_outcome(l7.lnk_name_mismatch, ctx(DOC, name="Invoice.pdf.lnk"), None)


def test_lnk008() -> None:
    out = check_outcome(
        l8.lnk_builder_artifacts,
        ctx(replace(DOC, machine_id="desktop-x", droid_mac="00:11:22:33:44:55")),
        Sev.INFO,
    )
    assert any("desktop-x" in e.value for e in out.drafts[0].evidence)
    check_outcome(l8.lnk_builder_artifacts, ctx(DOC), None)
