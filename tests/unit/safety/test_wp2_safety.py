"""WP-2 safety helpers: bounded_io, names, fs, xml (SEC-11/12/21/22/23/40)."""

from __future__ import annotations

import base64
import importlib.util
import os
import stat
import zlib
from pathlib import Path

import pytest
from tests.fixtures.builders import zip as zb

from malscope.core.enums import LimitName
from malscope.core.errors import BudgetExceeded
from malscope.core.filetypes import FileType
from malscope.safety import bounded_io as bio
from malscope.safety.fs import (
    create_temp_dir,
    is_within,
    open_dir,
    remove_tree,
    write_child,
    write_child_stream,
)
from malscope.safety.limits import Budget, Limits
from malscope.safety.names import analyze_entry_name, extension_matches, split_extensions
from malscope.safety.xml import XmlRejected, has_dtd, safe_xml_fromstring


def _budget(**kw: int) -> Budget:
    return Budget(Limits(**kw))


# --------------------------------------------------------------------------- bounded_io


def test_inflate_roundtrip_and_budget_accounting():
    data = b"malscope-test " * 10_000
    b = _budget()
    out = bio.inflate_all(zlib.compress(data), b, max_out=1 << 20)
    assert out == data and b.unpacked_bytes == len(data)


def test_inflate_max_out_raises_entry_size():
    with pytest.raises(BudgetExceeded) as exc:
        bio.inflate_all(zlib.compress(b"\x00" * 200_000), _budget(), max_out=1000)
    assert exc.value.limit is LimitName.ENTRY_SIZE


@pytest.mark.security
def test_ratio_guard_stops_bomb_streaming():  # ST-01/ST-04
    comp = zlib.compressobj()
    blob = b"".join(comp.compress(b"\x00" * (1 << 20)) for _ in range(30)) + comp.flush()
    guard = bio.RatioGuard(max_ratio=100, min_size=10 * 1024 * 1024)
    with pytest.raises(BudgetExceeded) as exc:
        bio.collect(bio.inflate_bounded([blob], _budget(), max_out=1 << 40, ratio=guard))
    assert exc.value.limit is LimitName.COMPRESSION_RATIO
    assert guard.produced <= 12 * 1024 * 1024


def test_total_budget_enforced():
    with pytest.raises(BudgetExceeded) as exc:
        bio.inflate_all(
            zlib.compress(b"a" * 100_000), _budget(max_total_unpacked_bytes=1000), max_out=1 << 20
        )
    assert exc.value.limit is LimitName.TOTAL_UNPACKED_BYTES


def test_gunzip_multi_member_and_truncated():
    data = zb.make_gzip(b"abc", members=3)
    assert bio.collect(bio.gunzip_bounded(data, _budget(), max_out=100)) == b"abc" * 3
    assert bio.collect(bio.gunzip_bounded(data[:15], _budget(), max_out=100)) == b""


@pytest.mark.security
def test_gzip_bomb_ratio():
    guard = bio.RatioGuard(100, 1024 * 1024)
    with pytest.raises(BudgetExceeded):
        bio.collect(
            bio.gunzip_bounded(
                zb.make_gzip_bomb(20 * 1024 * 1024), _budget(), max_out=1 << 40, ratio=guard
            )
        )


def test_bz2_and_lzma_bounded():
    import bz2
    import lzma

    raw = b"x" * 50_000
    assert bio.collect(bio.bz2_bounded(bz2.compress(raw), _budget(), max_out=1 << 20)) == raw
    assert bio.collect(bio.lzma_bounded(lzma.compress(raw), _budget(), max_out=1 << 20)) == raw
    with pytest.raises(BudgetExceeded):
        bio.collect(bio.lzma_bounded(lzma.compress(raw), _budget(), max_out=100))


def test_base64_hex_ascii_decoders():
    b = _budget()
    assert (
        bio.b64decode_bounded(base64.b64encode(b"hello")[:-1] + b"\n", b, max_out=100) == b"hello"
    )
    assert bio.hex_decode_bounded("68 65 6c", b, max_out=10) == b"hel"
    assert bio.asciihex_decode_bounded(b"68656C6>", b, max_out=10) == b"hel`"
    assert bio.ascii85_decode_bounded(base64.a85encode(b"abcd") + b"~>", b, max_out=10) == b"abcd"
    with pytest.raises(ValueError):
        bio.b64decode_bounded("!!!!", b, max_out=10)
    with pytest.raises(BudgetExceeded):
        bio.b64decode_bounded("QUFB" * 100, b, max_out=10)


def test_stream_zip_entry_bomb_rejected():
    import io
    import zipfile

    data = zb.make_zip_bomb(12 * 1024 * 1024)
    lim = Limits(compression_ratio_min_size=1024 * 1024)
    with zipfile.ZipFile(io.BytesIO(data)) as zf, pytest.raises(BudgetExceeded) as exc:
        bio.collect(bio.stream_zip_entry(zf, zf.infolist()[0], Budget(lim), lim))
    assert exc.value.limit is LimitName.COMPRESSION_RATIO


# --------------------------------------------------------------------------- names (ST-20)


@pytest.mark.security
@pytest.mark.parametrize(
    ("name", "code"),
    [
        ("../../../../tmp/pwned", "traversal"),
        ("..\\..\\Users\\Public\\x.lnk", "traversal"),
        ("/etc/cron.d/x", "absolute"),
        ("C:\\Windows\\x", "drive_letter"),
        ("\\\\?\\C:\\x", "device_path"),
        ("\\\\server\\share\\x", "unc"),
        ("a/../../x", "traversal"),
        ("x\x00.txt", "nul_byte"),
        ("\uff0e\uff0e\uff0f\uff0e\uff0e\uff0fx", "traversal"),
        ("file.txt:evil.exe", "ads"),
        ("invoice.pdf ", "trailing_space_dot"),
        ("invoice.pdf.", "trailing_space_dot"),
        ("report\u202efdp.exe", "bidi"),
        ("a\u200bb.txt", "zero_width"),
        ("report.\u0435xe", "homoglyph_extension"),
        ("invoice.pdf.exe", "double_extension"),
        ("report.pdf" + " " * 40 + ".exe", "space_padding"),
        ("x\x1b[31m.txt", "control_char"),
    ],
)
def test_name_flags(name: str, code: str):
    flags = analyze_entry_name(name)
    assert flags.has(code), flags.codes
    assert "\x1b" not in flags.display and "\u202e" not in flags.display


def test_name_benign_and_helpers():
    flags = analyze_entry_name(b"docs/report.pdf")
    assert flags.codes == () and not flags.is_traversal and flags.last_extension == ".pdf"
    assert analyze_entry_name("a" * 5000).has("too_long")
    assert split_extensions("backup.tar.gz") == (".tar", ".gz")
    assert extension_matches(".pdf", FileType.PE_EXE) is False
    assert extension_matches(".pdf", FileType.PDF) is True
    assert extension_matches(".xyz", FileType.PDF) is None


# --------------------------------------------------------------------------- fs (ST-27)


def test_write_child_permissions_and_no_overwrite(tmp_path):
    root = create_temp_dir(str(tmp_path))
    assert stat.S_IMODE(Path(root).stat().st_mode) == 0o700
    fd = open_dir(root)
    try:
        sha = "a" * 64
        name = write_child(fd, sha, [b"abc", b"def"])
        st = (Path(root) / name).stat()
        assert name == f"{sha}.bin" and stat.S_IMODE(st.st_mode) == 0o600 and not st.st_mode & 0o111
        with pytest.raises(FileExistsError):
            write_child(fd, sha, [b"x"])
        with pytest.raises(ValueError):
            write_child(fd, "../evil", [b"x"])
        n1, s1 = write_child_stream(fd, [b"hello"])
        n2, s2 = write_child_stream(fd, [b"hel", b"lo"])
        assert n1 == n2 == f"{s1}.bin" and s1 == s2
        assert sorted(p.name for p in Path(root).iterdir()) == sorted([name, n1])
    finally:
        os.close(fd)
    assert is_within(str(Path(root) / "x"), root) and not is_within("/etc", root)
    remove_tree(root)
    assert not Path(root).exists()


@pytest.mark.security
def test_write_child_refuses_symlink(tmp_path):
    root = create_temp_dir(str(tmp_path))
    target = tmp_path / "outside"
    (Path(root) / ("b" * 64 + ".bin")).symlink_to(target)
    fd = open_dir(root)
    try:
        with pytest.raises(OSError):
            write_child(fd, "b" * 64, [b"x"])
    finally:
        os.close(fd)
    assert not target.exists()


# --------------------------------------------------------------------------- xml (ST-18, ST-16)

XXE = [
    b'<?xml version="1.0"?><!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/passwd">]><r>&x;</r>',
    b'<!DOCTYPE lolz [<!ENTITY a "aaaa"><!ENTITY b "&a;&a;&a;">]><r>&b;</r>',
    b'<!DOCTYPE r SYSTEM "http://canary.invalid/x"><r/>',
    b'<!DOCTYPE r [<!ENTITY % p SYSTEM "http://canary.invalid/p"> %p;]><r/>',
    '<?xml version="1.0" encoding="UTF-16"?><!DOCTYPE r [<!ENTITY x "y">]><r/>'.encode("utf-16"),
]


@pytest.mark.security
@pytest.mark.parametrize("use_defused", [True, False])
@pytest.mark.parametrize("doc", XXE)
def test_xml_rejects_dtd(doc: bytes, use_defused: bool):
    assert has_dtd(doc)
    with pytest.raises(XmlRejected) as exc:
        safe_xml_fromstring(doc, use_defusedxml=use_defused)
    assert exc.value.reason == "dtd"


@pytest.mark.security
@pytest.mark.parametrize("use_defused", [True, False])
def test_xml_depth_size_and_ok(use_defused: bool):
    if use_defused and importlib.util.find_spec("defusedxml") is None:
        pytest.skip("defusedxml not installed (optional [xml] extra)")
    with pytest.raises(XmlRejected):
        safe_xml_fromstring(b"<a>" * 100_000 + b"</a>" * 100_000, use_defusedxml=use_defused)
    with pytest.raises(XmlRejected):
        safe_xml_fromstring(b"<a/>", max_bytes=2, use_defusedxml=use_defused)
    with pytest.raises(XmlRejected):
        safe_xml_fromstring(b"<a><b></a>", use_defusedxml=use_defused)
    root = safe_xml_fromstring(b'<r xmlns="urn:x" a="1"><c>t</c></r>', use_defusedxml=use_defused)
    assert root.tag == "{urn:x}r" and root[0].text == "t"
