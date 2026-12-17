"""Model-level tests for ARC-001..011 (positive, negative, boundaries)."""

from __future__ import annotations

from dataclasses import replace

from tests.checks.scr._wp4 import check_outcome, child

from malscope.checks.arc import (
    arc_001_path_traversal as a1,
)
from malscope.checks.arc import (
    arc_002_name_collision as a2,
)
from malscope.checks.arc import (
    arc_003_executable_content as a3,
)
from malscope.checks.arc import (
    arc_004_encrypted_archive as a4,
)
from malscope.checks.arc import (
    arc_005_zip_bomb as a5,
)
from malscope.checks.arc import (
    arc_006_hidden_loader_triad as a6,
)
from malscope.checks.arc import (
    arc_007_nested_container as a7,
)
from malscope.checks.arc import (
    arc_008_entry_name_deception as a8,
)
from malscope.checks.arc import (
    arc_009_zip_structure as a9,
)
from malscope.checks.arc import (
    arc_010_autorun_inf as a10,
)
from malscope.checks.arc import (
    arc_011_image_metadata as a11,
)
from malscope.core.context import ArtifactFeatures
from malscope.core.enums import Severity as Sev
from malscope.core.filetypes import FileType as T
from malscope.core.modelkeys import ARCHIVE
from malscope.core.parsed import ArchiveEntry, ArchiveListing
from malscope.testing import make_check_context

MB = 1024 * 1024
PW = "infected"


def e(name: str, **kw):  # type: ignore[no-untyped-def]
    base = dict(
        name_display=name,
        name_raw_b64="",
        is_dir=name.endswith("/"),
        is_symlink=False,
        is_hardlink=False,
        is_special=False,
        link_target=None,
        compressed_size=10,
        declared_size=10,
        encrypted=False,
        hidden=False,
    )
    base.update(kw)
    return ArchiveEntry(**base)  # type: ignore[arg-type]


def ctx(entries, fmt=T.ZIP, *, real=None, **kw):  # type: ignore[no-untyped-def]
    listing = ArchiveListing(
        format=fmt,
        entries=tuple(entries),
        entries_total=len(entries),
        encrypted_header=False,
        comment=None,
        anomalies=tuple(kw.pop("anomalies", ())),
        volume_info=kw.pop("volume_info", {}),
        anomaly_entries=tuple(kw.pop("anomaly_entries", ())),
    )
    return make_check_context(real or fmt, b"", models={ARCHIVE: listing}, **kw)


def test_arc001() -> None:
    check_outcome(a1.arc_path_traversal, ctx([e("../../x.txt")]), Sev.HIGH)
    check_outcome(
        a1.arc_path_traversal,
        ctx([e(r"..\..\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\a.txt")]),
        Sev.CRITICAL,
    )
    check_outcome(a1.arc_path_traversal, ctx([e("../evil.exe")]), Sev.CRITICAL)
    check_outcome(
        a1.arc_path_traversal,
        ctx([e("docs/link", is_symlink=True, link_target="../docs/a.txt")]),
        Sev.MEDIUM,
    )
    check_outcome(a1.arc_path_traversal, ctx([e("docs/a.txt"), e("b/c.txt")]), None)


def test_arc002() -> None:
    entries = [e("a.pdf "), e("a.pdf /"), e("a.pdf /a.pdf .cmd")]
    check_outcome(a2.arc_name_collision, ctx(entries), Sev.CRITICAL)
    check_outcome(a2.arc_name_collision, ctx([e("a.pdf"), e("b/a.pdf")]), None)


def test_arc003_boundary() -> None:
    check_outcome(a3.arc_executable_content, ctx([e("a.exe"), e("b.txt"), e("c.txt")]), Sev.HIGH)
    check_outcome(
        a3.arc_executable_content, ctx([e("a.exe"), e("b.txt"), e("c.txt"), e("d.txt")]), Sev.MEDIUM
    )
    check_outcome(
        a3.arc_executable_content,
        ctx([e("a.exe")] + [e(f"{i}.txt") for i in range(9)], T.ISO),
        Sev.HIGH,
    )
    check_outcome(
        a3.arc_executable_content,
        ctx([e("a.txt")], children=(child(T.PE_DLL, name="x"),)),
        Sev.HIGH,
    )
    check_outcome(a3.arc_executable_content, ctx([e("a.txt"), e("b.pdf")]), None)


def test_arc004() -> None:
    check_outcome(a4.arc_encrypted_archive, ctx([e("a.pdf", encrypted=True)]), Sev.MEDIUM)
    out = check_outcome(
        a4.arc_encrypted_archive,
        ctx([e("invoice.exe", encrypted=True)], children=(child(T.PE_EXE, password=PW),)),
        Sev.HIGH,
    )
    assert any("infected" in x.value for x in out.drafts[0].evidence)
    check_outcome(a4.arc_encrypted_archive, ctx([e("a.pdf")]), None)


def test_arc005_boundary() -> None:
    check_outcome(
        a5.arc_zip_bomb,
        ctx([e("z.bin", declared_size=20 * MB, compressed_size=20 * MB // 1000)]),
        Sev.HIGH,
    )
    check_outcome(
        a5.arc_zip_bomb,
        ctx([e("z.bin", declared_size=20 * MB, compressed_size=20 * MB // 99)]),
        None,
    )
    check_outcome(
        a5.arc_zip_bomb, ctx([e("z.bin", declared_size=10 * MB, compressed_size=1)]), None
    )  # not > 10 MB
    check_outcome(a5.arc_zip_bomb, ctx([e("a")], anomalies=["overlapping_entries"]), Sev.HIGH)


def test_arc006() -> None:
    check_outcome(
        a6.arc_hidden_loader_triad, ctx([e("data.dll", hidden=True), e("Invoice.lnk")]), Sev.HIGH
    )
    check_outcome(a6.arc_hidden_loader_triad, ctx([e("__MACOSX/.x"), e("Invoice.lnk")]), None)
    check_outcome(
        a6.arc_hidden_loader_triad, ctx([e("data.dll", hidden=True), e("readme.txt")]), None
    )


def test_arc007_depth_boundary() -> None:
    inner = (child(T.ZIP, name="in.zip"),)
    check_outcome(a7.arc_nested_container, ctx([e("in.zip")], children=inner), Sev.LOW)
    deep = ArtifactFeatures(container_depth=1, ancestor_types=(T.ZIP,))
    check_outcome(
        a7.arc_nested_container, ctx([e("in.zip")], children=inner, features=deep), Sev.MEDIUM
    )
    check_outcome(a7.arc_nested_container, ctx([e("in.7z", encrypted=True)]), Sev.MEDIUM)
    check_outcome(a7.arc_nested_container, ctx([e("a.txt")]), None)


def test_arc008() -> None:
    check_outcome(a8.arc_entry_name_deception, ctx([e("invoice.pdf.exe")]), Sev.HIGH)
    check_outcome(a8.arc_entry_name_deception, ctx([e("report.pdf.zip")]), Sev.MEDIUM)
    check_outcome(a8.arc_entry_name_deception, ctx([e("report\u202efdp.exe")]), Sev.HIGH)
    check_outcome(
        a8.arc_entry_name_deception, ctx([e("report.\u0435xe")]), Sev.MEDIUM
    )  # Cyrillic e
    check_outcome(a8.arc_entry_name_deception, ctx([e("a" + " " * 5 + ".exe")]), Sev.HIGH)
    check_outcome(a8.arc_entry_name_deception, ctx([e("a" + " " * 4 + ".exe")]), None)
    check_outcome(a8.arc_entry_name_deception, ctx([e("backup.tar.gz"), e("report.pdf")]), None)
    extracted = (child(T.PE_EXE, name="invoice.pdf.exe"),)
    check_outcome(
        a8.arc_entry_name_deception, ctx([e("invoice.pdf.exe")], children=extracted), None
    )


def test_arc009() -> None:
    check_outcome(a9.arc_zip_structure, ctx([e("a")], anomalies=["concatenated_zip"]), Sev.MEDIUM)
    check_outcome(
        a9.arc_zip_structure,
        ctx([e("a")], anomalies=["lfh_only_entries"], anomaly_entries=["x.exe"]),
        Sev.HIGH,
    )
    check_outcome(
        a9.arc_zip_structure,
        ctx([e("a")], anomalies=["prepended_data"], features=ArtifactFeatures(installer="7z-sfx")),
        None,
    )
    check_outcome(a9.arc_zip_structure, ctx([e("a")], anomalies=["overlapping_entries"]), None)


def test_arc010() -> None:
    check_outcome(a10.arc_autorun_inf, ctx([e("AUTORUN.INF")], T.ISO), Sev.MEDIUM)
    check_outcome(a10.arc_autorun_inf, ctx([e("sub/autorun.inf")], T.ISO), None)


def test_arc011() -> None:
    out = check_outcome(
        a11.arc_image_metadata,
        ctx([e("a")], T.ISO, volume_info={"application_id": "IMGBURN V2.5"}),
        Sev.INFO,
    )
    assert any("IMGBURN" in x.value for x in out.drafts[0].evidence)
    check_outcome(a11.arc_image_metadata, ctx([e("a")], T.ISO), None)


def test_listing_untouched_by_replace() -> None:
    assert replace(e("a"), hidden=True).hidden
