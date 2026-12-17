"""LNK, archive, HTML, text and script analyzers, plus a deterministic mutation fuzz (ST-70)."""

from __future__ import annotations

import contextlib

import pytest
from tests.fixtures.builders import elf, iso, lnk, ole, ooxml, pdf, pe, rtf, text, zip

from malscope.analyzers.builtin import LocalModelProvider, analyze_bytes, make_artifact_for
from malscope.core.errors import BudgetExceeded, ModelUnavailable, ParseFailed
from malscope.core.filetypes import FileType as F
from malscope.core.modelkeys import ARCHIVE, HTML, LNK, SCRIPT, TEXT, ModelKey
from malscope.safety.limits import Limits


def test_lnk_full():
    data = lnk.make_lnk(
        args=" " * 300 + "-w hidden -c Write-Output malscope-test",
        icon="\\\\203.0.113.10\\icons\\pdf.ico",
        show_cmd=7,
        idlist_path="C:\\Windows\\System32\\cmd.exe",
        env_target="%COMSPEC%",
        icon_env="%SystemRoot%\\x.ico",
        working_dir="C:\\",
        name="Invoice",
        append=b"PK\x03\x04" + b"x" * 100,
    )
    m = analyze_bytes(LNK, data)
    assert m.target_path == lnk.POWERSHELL and m.arguments and m.arguments.startswith(" " * 300)
    assert m.show_command == 7 and m.icon_location == "\\\\203.0.113.10\\icons\\pdf.ico"
    assert m.env_target == "%COMSPEC%" and m.icon_env_location == "%SystemRoot%\\x.ico"
    assert m.machine_id == "malscope-pc" and m.droid_mac == "00:50:56:c0:00:01"
    assert m.idlist_path == "C:\\Windows\\System32\\cmd.exe" and m.parser == "stdlib"
    assert (
        len(data) - m.structure_size == 104 and m.volume_serial == "1234ABCD" and m.drive_type == 3
    )
    assert m.name_string == "Invoice" and m.working_dir == "C:\\" and dict(m.file_times)["creation"]


def test_lnk_ansi_network_target():
    m = analyze_bytes(
        LNK,
        lnk.make_lnk(
            target=None, net_name="\\\\203.0.113.10@SSL\\DavWWWRoot", unicode=False, args="x"
        ),
    )
    assert m.net_name == "\\\\203.0.113.10@SSL\\DavWWWRoot" and m.arguments == "x"


@pytest.mark.parametrize("cut", [10, 76, 120])
def test_lnk_truncated(cut: int):
    with pytest.raises(ParseFailed):
        analyze_bytes(LNK, lnk.make_lnk(args="x" * 50)[:cut], type_hint=F.LNK)


def test_archive_zip_listing():
    data = zip.make_zip(
        [
            zip.ZipEntrySpec("../../x.txt", b"a"),
            zip.ZipEntrySpec("link", b"/etc/passwd", unix_mode=0o120777),
            zip.ZipEntrySpec("data.dll", b"MZ", dos_attr=2),
            zip.ZipEntrySpec("inv.exe", b"x", encrypted=True),
            zip.ZipEntrySpec("big", b"x", declared_size=0xFFFFFF00, comment=b"c"),
        ],
        prefix=b"JUNK" * 10,
        comment=b"hi",
    )
    m = analyze_bytes(ARCHIVE, data, type_hint=F.ZIP)
    by = {e.name_display: e for e in m.entries}
    assert by["link"].is_symlink and by["link"].link_target == "/etc/passwd"
    assert (
        by["data.dll"].hidden and by["inv.exe"].encrypted and by["big"].declared_size == 0xFFFFFF00
    )
    assert "prepended_data" in m.anomalies and m.comment == "hi" and m.entries_total == 5


@pytest.mark.security
def test_archive_zip_structure_anomalies():
    cat = zip.make_zip([("a.txt", b"a")]) + zip.make_zip([("hidden.exe", b"b")])
    m = analyze_bytes(ARCHIVE, cat)
    assert {"multiple_eocd", "concatenated_zip", "lfh_only_entries"} <= set(m.anomalies)
    assert "a.txt" in m.anomaly_entries
    assert "overlapping_entries" in analyze_bytes(ARCHIVE, zip.make_overlapping_zip()).anomalies


@pytest.mark.security
def test_archive_entry_limit_before_zipfile():  # ST-15
    m = analyze_bytes(ARCHIVE, zip.make_zip_many(50), limits=Limits(max_archive_entries_listed=10))
    assert m.truncated and len(m.entries) == 10 and m.entries_total == 50


@pytest.mark.security
def test_archive_tar_links_and_devices():  # ST-22
    data = zip.make_tar(
        [
            zip.TarMemberSpec("l", kind="symlink", linkname="/etc/passwd"),
            zip.TarMemberSpec("h", kind="hardlink", linkname="/etc/shadow"),
            zip.TarMemberSpec("c", kind="chr"),
            zip.TarMemberSpec("f", kind="fifo"),
            ("../x", b"x"),
        ]
    )
    m = analyze_bytes(ARCHIVE, data)
    flags = {
        e.name_display: (e.is_symlink, e.is_hardlink, e.is_special, e.link_target)
        for e in m.entries
    }
    assert (
        flags["l"] == (True, False, False, "/etc/passwd")
        and flags["h"][1]
        and flags["c"][2]
        and flags["f"][2]
    )


@pytest.mark.security
def test_archive_tar_negative_size():  # ST-13
    with pytest.raises(ParseFailed):
        analyze_bytes(ARCHIVE, zip.make_tar_negative_size(), type_hint=F.TAR)


def test_archive_gzip_and_iso():
    g = analyze_bytes(ARCHIVE, zip.make_gzip(b"hello", name="a.tar"))
    assert g.entries[0].name_display == "a.tar" and g.entries[0].declared_size == 5
    m = analyze_bytes(
        ARCHIVE,
        iso.make_iso(
            [iso.IsoFileSpec("PAYLOAD.DLL", b"MZ", hidden=True), ("INVOICE.LNK", b"L")],
            joliet=True,
            joliet_only=[iso.IsoFileSpec("SECRET.EXE", b"x")],
        ),
    )
    by = {e.name_display: e for e in m.entries}
    assert by["PAYLOAD.DLL"].hidden and not by["INVOICE.LNK"].hidden
    assert m.volume_info["application_id"] == "PYCDLIB" and "fs_view_mismatch" in m.anomalies
    assert m.anomaly_entries == ("SECRET.EXE",)


@pytest.mark.security
def test_archive_iso_dir_loop():  # ST-14
    assert (
        "dir_loop"
        in analyze_bytes(ARCHIVE, iso.make_iso([("A.TXT", b"x")], dir_loop=True)).anomalies
    )


def test_archive_rar_and_7z_headers():
    m = analyze_bytes(ARCHIVE, b"Rar!\x1a\x07\x01\x00" + b"\x00" * 20)
    assert m.format is F.RAR and "content_not_extracted" in m.anomalies
    assert analyze_bytes(ARCHIVE, b"7z\xbc\xaf\x27\x1c" + b"\x00" * 26).anomalies == (
        "listing_unsupported",
    )


def test_html_models():
    m = analyze_bytes(HTML, text.make_html_smuggling())
    assert m.title == "Invoice" and len(m.scripts) == 1 and m.large_literals
    m = analyze_bytes(HTML, text.make_phish_form())
    assert m.forms == (("https://collect.example.invalid/p", True),) and m.meta_refresh
    assert m.iframes == (("https://frame.example.invalid/", True),)
    assert m.downloads == (("https://dl.example.invalid/setup.exe", "setup.exe"),)
    m = analyze_bytes(HTML, text.make_svg_script())
    assert m.root_tag == "svg" and m.event_handlers[0].startswith("svg onload=")
    assert analyze_bytes(HTML, text.make_hta()).hta_attributes["windowstate"] == "minimize"


def test_text_view_strings_and_text_types():
    tv = analyze_bytes(TEXT, text.make_strings_fixture())
    values = {s.value for s in tv.strings}
    assert "vssadmin delete shadows" in values and any(s.encoding == "utf16le" for s in tv.strings)
    assert analyze_bytes(TEXT, text.make_script("ps1", bom="utf-16-le")).encoding == "utf-16-le"
    tv = analyze_bytes(TEXT, ooxml.make_ooxml("docx", body_text="hello-ooxml"))
    assert "hello-ooxml" in tv.text and any(s.origin == "word/document.xml" for s in tv.strings)
    assert "malscope test page" in analyze_bytes(TEXT, pdf.make_pdf()).text


def test_text_view_string_cap():
    tv = analyze_bytes(TEXT, text.make_strings_fixture(), limits=Limits(max_strings_per_artifact=3))
    assert len(tv.strings) == 3 and tv.truncated


def test_script_normalization():
    raw = (
        b"$a = 'Inv'+'oke'+'-Ex'+\"pression\"; I`E`X ([char]65+[char]66); "
        b"p^o^w^e^r^s^h^e^l^l; String.fromCharCode(104,105)"
    )
    m = analyze_bytes(SCRIPT, raw, type_hint=F.PS1)
    assert "'Invoke-Expression'" in m.normalized_text and "IEX ('AB')" in m.normalized_text
    assert "powershell" in m.normalized_text and "'hi'" in m.normalized_text and m.line_count == 1


# --------------------------------------------------------------------------- mutation fuzz (ST-70)

SEEDS = {
    "pe": pe.make_min_pe(
        imports={"k.dll": ["A", 3]},
        exports=[pe.ExportSpec("X")],
        tls_callbacks=[0x1000],
        resources=[pe.ResourceSpec(10, 1, b"x" * 64)],
        version_info={"A": "b"},
    ),
    "dotnet": pe.make_min_dotnet(),
    "elf": elf.make_min_elf(needed=["libc.so.6"], dynsym=[("a", True)]),
    "ole": ole.make_ole_doc(vba_modules={"M": "Sub A()\nEnd Sub"}),
    "ooxml": ooxml.make_ooxml("docm", vba_modules={"M": "x"}),
    "rtf": rtf.make_rtf(objects=[rtf.RtfObjectSpec()]),
    "pdf": pdf.make_pdf(open_action_js="x", embedded_files=[("a", b"b")]),
    "lnk": lnk.make_lnk(args="x", icon="y"),
    "zip": zip.make_zip([("a", b"b" * 100)]),
    "iso": iso.make_iso([("A.TXT", b"x")]),
    "html": text.make_phish_form(),
}
_ALLOWED = (ModelUnavailable, BudgetExceeded)


def _mutations(data: bytes, seed: int, n: int = 40) -> list[bytes]:
    rnd = text.deterministic_bytes(n * 8, seed=seed)
    out = []
    for i in range(n):
        pos = int.from_bytes(rnd[i * 8 : i * 8 + 4], "little") % max(len(data), 1)
        val = rnd[i * 8 + 4]
        mode = rnd[i * 8 + 5] % 4
        if mode == 0:
            out.append(data[:pos])
        elif mode == 1:
            out.append(data[:pos] + bytes([val]) + data[pos + 1 :])
        elif mode == 2:
            out.append(data[:pos] + b"\xff\xff\xff\x7f" + data[pos + 4 :])
        else:
            out.append(data[:pos] + b"\x00" * 16 + data[pos + 16 :])
    return out


@pytest.mark.security
@pytest.mark.parametrize("kind", sorted(SEEDS))
def test_analyzers_never_crash_on_mutations(kind: str):
    from malscope.core import modelkeys

    keys: list[ModelKey[object]] = list(modelkeys.ALL_MODEL_KEYS)
    for i, sample in enumerate(_mutations(SEEDS[kind], seed=hash(kind) & 0xFFFF)):
        art = make_artifact_for(sample, f"f{i}.bin")
        provider = LocalModelProvider(art, sample, Limits(root_timeout_s=30))
        for key in keys:
            with contextlib.suppress(*_ALLOWED):
                provider.get(key)
