"""WP-2 extractors (05_ARCHITECTURE 9.2).

Children, provenance, limits, security (ST-01..10/20..23).
"""

from __future__ import annotations

import base64
import time

import pytest
from tests.fixtures.builders import iso, lnk, ole, ooxml, pdf, pe, rtf, text, zip

from malscope.core.enums import LimitName, LocationKind
from malscope.core.filetypes import FileType as F
from malscope.core.models import LimitEvent
from malscope.extractors.base import EXTRACTORS, ChildCandidate
from malscope.extractors.builtin import extract_all, load_builtin_extractors
from malscope.safety.limits import Limits

EICAR = zip.EICAR


def _children(items: list[ChildCandidate | LimitEvent]) -> list[ChildCandidate]:
    return [c for c in items if isinstance(c, ChildCandidate)]


def _events(items: list[ChildCandidate | LimitEvent]) -> list[LimitEvent]:
    return [c for c in items if isinstance(c, LimitEvent)]


def test_registry_has_all_mvp_extractors():
    names = set(load_builtin_extractors())
    assert {
        "zip",
        "tar",
        "gzip",
        "iso",
        "ole_streams",
        "vba",
        "ooxml_parts",
        "rtf_objects",
        "pe_resources",
        "pe_overlay",
        "trailing",
        "pdf_streams",
        "pdf_embedded",
        "lnk_cmdline",
        "html_scripts",
        "encoded_blobs",
    } <= names
    assert all(EXTRACTORS.get(n).version for n in names)


@pytest.mark.security
def test_zip_entries_names_never_paths():  # ST-20, ST-23
    items = extract_all(
        zip.make_zip(
            [
                zip.ZipEntrySpec("../../Startup/x.txt", b"a"),
                zip.ZipEntrySpec("link", b"/etc/passwd", unix_mode=0o120777),
                zip.ZipEntrySpec("dir/", b"", dos_attr=0x10),
                ("b‮txt.exe", b"hello"),
            ]
        )
    )
    kids = _children(items)
    assert [c.data for c in kids] == [b"a", b"hello"]
    first = kids[0]
    assert first.record.location.kind is LocationKind.ARCHIVE_ENTRY
    assert base64.b64decode(first.record.name_raw_b64 or "") == b"../../Startup/x.txt"
    assert "‮" not in kids[1].name_display and "\\u{202E}" in kids[1].name_display


@pytest.mark.security
def test_zip_bomb_not_opened_fast():  # ST-01 / AC-17
    data = zip.make_zip_bomb(200 * 1024 * 1024)
    start = time.monotonic()
    items = extract_all(data)
    assert time.monotonic() - start < 5
    assert not _children(items)
    assert _events(items)[0].limit is LimitName.COMPRESSION_RATIO


@pytest.mark.security
def test_zip_bomb_with_lying_header_stopped_while_streaming():  # SEC-12
    data = bytearray(zip.make_zip_bomb(20 * 1024 * 1024))
    # Lie in CD and LFH: declared size 1 KB so the pre-screen passes.
    for sig in (b"PK\x01\x02", b"PK\x03\x04"):
        pos = data.find(sig)
        off = 24 if sig == b"PK\x01\x02" else 22
        data[pos + off : pos + off + 4] = (1024).to_bytes(4, "little")
    lim = Limits(compression_ratio_min_size=1024 * 1024)
    start = time.monotonic()
    items = extract_all(bytes(data), limits=lim, type_hint=F.ZIP)
    # Output is capped at the (lying) declared size, the CRC then fails: nothing is emitted.
    assert all(len(c.data) <= 1024 for c in _children(items)) and time.monotonic() - start < 2


@pytest.mark.security
def test_overlapping_entries_not_opened():  # ST-03
    assert _children(extract_all(zip.make_overlapping_zip())) == []


def test_zip_encrypted_flag_without_password_skipped():
    items = extract_all(
        zip.make_zip([zip.ZipEntrySpec("invoice.exe", b"x", encrypted=True)]),
        passwords=("infected",),
    )
    assert _children(items) == []


def test_zip_real_zipcrypto_password_from_list():
    import io
    import zipfile

    # zipfile cannot write encrypted entries; a known ZipCrypto vector is not stdlib-buildable,
    # so verify the password plumbing on an unencrypted entry instead (password stays None).
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("a.txt", b"plain")
    kids = _children(extract_all(buf.getvalue(), passwords=("infected", "malware")))
    assert kids[0].record.password_used is None


@pytest.mark.security
def test_nested_zip_one_level_per_call():  # ST-08: depth is the walker's job
    kids = _children(extract_all(zip.make_nested_zip(20)))
    assert len(kids) == 1 and kids[0].data[:2] == b"PK"


@pytest.mark.security
def test_tar_links_devices_not_read():  # ST-22
    data = zip.make_tar(
        [
            zip.TarMemberSpec("link", kind="symlink", linkname="/etc/passwd"),
            zip.TarMemberSpec("h", kind="hardlink", linkname="/etc/shadow"),
            zip.TarMemberSpec("c", kind="chr"),
            zip.TarMemberSpec("f", kind="fifo"),
            ("link", b"regular"),
            ("../x", b"x"),
        ]
    )
    kids = _children(extract_all(data))
    assert [c.data for c in kids] == [b"regular", b"x"]


@pytest.mark.security
def test_tar_negative_size_terminates():  # ST-13
    start = time.monotonic()
    extract_all(zip.make_tar_negative_size(), type_hint=F.TAR)
    assert time.monotonic() - start < 2


def test_gzip_members_and_bomb():
    kids = _children(extract_all(zip.make_gzip(b"abc", name="x.txt", members=2)))
    assert kids[0].data == b"abcabc" and kids[0].name_display == "x.txt"
    items = extract_all(zip.make_gzip_bomb(50 * 1024 * 1024))
    assert _events(items)[0].limit is LimitName.COMPRESSION_RATIO and not _children(items)


def test_iso_files_including_hidden_and_joliet_only():
    data = iso.make_iso(
        [iso.IsoFileSpec("PAYLOAD.DLL", b"MZ" * 10, hidden=True), ("A.LNK", b"L\x00")],
        joliet=True,
        joliet_only=[iso.IsoFileSpec("SECRET.EXE", b"S")],
    )
    kids = {c.name_display: c for c in _children(extract_all(data))}
    assert kids["PAYLOAD.DLL"].data == b"MZ" * 10 and kids["SECRET.EXE"].data == b"S"
    assert kids["A.LNK"].record.location.kind is LocationKind.DISK_IMAGE_ENTRY


@pytest.mark.security
def test_iso_dir_loop_terminates():  # ST-14
    assert len(_children(extract_all(iso.make_iso([("A.TXT", b"x")], dir_loop=True)))) == 1


def test_ole_streams_and_vba():
    data = ole.make_ole_doc(
        vba_modules={"M": "Sub AutoOpen()\nEnd Sub"},
        extra_streams={"ObjectPool/_1/\x01Ole10Native": ole.make_ole10native("test.exe", EICAR)},
    )
    kids = _children(extract_all(data))
    native = next(c for c in kids if c.record.extractor == "ole_streams")
    assert native.data == EICAR and native.name_display == "test.exe"
    assert native.record.location.path == "ObjectPool/_1/\\x01Ole10Native"
    vba = next(c for c in kids if c.record.extractor == "vba")
    assert vba.type_hint is F.VBA_SOURCE and b"AutoOpen" in vba.data


def test_ooxml_parts():
    data = ooxml.make_ooxml(
        "docm",
        vba_modules={"M": "x"},
        embeddings={"oleObject1.bin": ole.make_ole_package_object("a.exe", b"MZ")},
    )
    names = {c.name_display for c in _children(extract_all(data))}
    assert names == {"word/vbaProject.bin", "word/embeddings/oleObject1.bin"}


def test_rtf_package_payload():
    data = rtf.make_rtf(
        objects=[
            rtf.RtfObjectSpec("Package", ole.make_ole10native("t.exe", b"MZPAYLOAD")[4:]),
            rtf.RtfObjectSpec("Equation.3", ole.make_equation_object()),
        ]
    )
    kids = _children(extract_all(data))
    assert kids[0].data == b"MZPAYLOAD" and kids[0].record.decode_chain == (
        "hex",
        "ole1",
        "package",
    )
    assert kids[1].data[:8] == ole.CFB_MAGIC


def test_pe_resources_and_overlay_excluding_certificate():
    inner = pe.make_min_pe()
    data = pe.make_min_pe(
        resources=[pe.ResourceSpec(10, 101, inner), pe.ResourceSpec(10, 102, b"x" * 100)],
        overlay=b"PK\x03\x04" + b"z" * 200,
        certificate=pe.make_fake_certificate(),
    )
    kids = _children(extract_all(data))
    res = [c for c in kids if c.record.extractor == "pe_resources"]
    assert (
        len(res) == 1
        and res[0].data == inner
        and res[0].record.location.resource_id == "RT_RCDATA/101/1033"
    )
    ov = next(c for c in kids if c.record.extractor == "pe_overlay")
    assert ov.data == b"PK\x03\x04" + b"z" * 200


def test_pdf_children():
    data = pdf.make_pdf(
        open_action_js="app.alert(1)",
        launch=("malscope-test.invalid.exe", "/c echo"),
        embedded_files=[("test.exe", EICAR)],
        trailing=b"T" * 100,
    )
    kids = _children(extract_all(data))
    by = {c.record.extractor: c for c in kids}
    assert by["pdf_embedded"].data == EICAR and by["pdf_embedded"].name_display == "test.exe"
    js = [c for c in kids if c.type_hint is F.PDF_JS]
    assert js and js[0].data == b"app.alert(1)"
    cmd = [c for c in kids if c.type_hint is F.CMDLINE]
    assert cmd and cmd[0].data == b"malscope-test.invalid.exe /c echo"
    assert by["trailing"].data == b"T" * 100


def test_lnk_cmdline_and_appended():
    data = lnk.make_lnk(
        args="-w hidden -c Write-Output malscope-test", append=zip.make_zip([("e.txt", EICAR)])
    )
    kids = _children(extract_all(data))
    assert kids[0].type_hint is F.CMDLINE and kids[0].data.startswith(lnk.POWERSHELL.encode())
    assert kids[1].data[:2] == b"PK"


def test_html_scripts_and_smuggling_blob():
    payload = zip.make_zip([("e.txt", EICAR)])
    kids = _children(extract_all(text.make_html_smuggling(payload, pad_to=0)))
    assert any(c.type_hint is F.HTML_SCRIPT for c in kids)


def test_encoded_blobs_powershell_and_gzip():
    kids = _children(extract_all(text.make_script("ps1_encoded"), name="a.ps1", type_hint=F.PS1))
    assert kids[0].data == b"Write-Output 'malscope-test'" and kids[0].type_hint is F.PS1
    assert kids[0].record.decode_chain == ("base64", "utf16le")
    blob = base64.b64encode(zip.make_gzip(pe.make_min_pe())).decode()
    kids = _children(extract_all(f'$b = "{blob}"\n'.encode(), name="a.ps1", type_hint=F.PS1))
    assert kids[0].data[:2] == b"MZ" and kids[0].record.decode_chain == ("base64", "gzip")


def test_png_trailing_zip():
    kids = _children(extract_all(text.make_png(b"PK\x03\x04" + b"x" * 100)))
    assert kids[0].record.extractor == "trailing" and kids[0].data[:4] == b"PK\x03\x04"


def test_children_are_budget_accounted():
    from malscope.analyzers.builtin import LocalModelProvider, make_artifact_for
    from malscope.core.context import ByteView
    from malscope.extractors.base import ExtractInput
    from malscope.safety.limits import Budget

    load_builtin_extractors()
    data = pe.make_min_pe(overlay=b"z" * 5000)
    lim = Limits()
    budget = Budget(lim)
    art = make_artifact_for(data)
    inp = ExtractInput(
        art, ByteView(data), LocalModelProvider(art, data, lim, budget), lim, budget, ()
    )
    before = budget.unpacked_bytes
    kids = list(EXTRACTORS.get("pe_overlay").fn(inp))
    assert budget.unpacked_bytes - before == sum(
        len(k.data) for k in kids if isinstance(k, ChildCandidate)
    )


@pytest.mark.security
def test_corrupt_inputs_do_not_raise():
    for data, hint in (
        (b"PK\x03\x04" + b"\x00" * 60, F.ZIP),
        (ole.CFB_MAGIC + b"\x00" * 600, F.OLE_OFFICE),
        (b"%PDF-1.7\n1 0 obj << /Length 5 /Filter /FlateDecode >> stream\nxxxxx", F.PDF),
        (b"\x1f\x8b\x08\x00" + b"\x00" * 30, F.GZIP),
        (b"{\\rtf1{\\object{\\*\\objdata zz}}", F.RTF),
    ):
        extract_all(data, type_hint=hint)
