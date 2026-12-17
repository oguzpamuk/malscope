"""Model- and byte-level tests for the GEN family (catalog 8.1)."""

from __future__ import annotations

import base64
import gzip
import struct
from collections.abc import Callable
from typing import Any

import pytest

from malscope.checks.gen import (
    gen_001_extension_mismatch as g001,
)
from malscope.checks.gen import (
    gen_002_double_extension as g002,
)
from malscope.checks.gen import (
    gen_003_bidi_invisible_name as g003,
)
from malscope.checks.gen import (
    gen_004_name_padding as g004,
)
from malscope.checks.gen import (
    gen_005_homoglyph_extension as g005,
)
from malscope.checks.gen import (
    gen_006_risky_extension as g006,
)
from malscope.checks.gen import (
    gen_007_polyglot as g007,
)
from malscope.checks.gen import (
    gen_008_trailing_data as g008,
)
from malscope.checks.gen import (
    gen_009_embedded_pe as g009,
)
from malscope.checks.gen import (
    gen_010_global_entropy as g010,
)
from malscope.checks.gen import (
    gen_011_local_entropy as g011,
)
from malscope.checks.gen import (
    gen_012_corrupt_file as g012,
)
from malscope.checks.gen import (
    gen_013_binary_padding as g013,
)
from malscope.checks.gen import (
    gen_014_eicar as g014,
)
from malscope.checks.gen import (
    gen_015_installer as g015,
)
from malscope.checks.gen import (
    gen_016_encoded_pe as g016,
)
from malscope.checks.gen import (
    gen_017_decoded_blob as g017,
)
from malscope.checks.gen import (
    gen_018_xor_pe as g018,
)
from malscope.checks.gen import (
    gen_020_yara as g020,
)
from malscope.checks.gen import (
    gen_021_no_type_pack as g021,
)
from malscope.checks.gen import (
    gen_022_limit_reached as g022,
)
from malscope.checks.gen import (
    gen_023_targeting_keyword as g023,
)
from malscope.checks.gen._magic import EICAR
from malscope.core.check import CheckOutcome
from malscope.core.context import ArtifactFeatures, ScanSettings
from malscope.core.deps import is_available
from malscope.core.enums import CheckStatus, LimitName, LocationKind, Severity
from malscope.core.filetypes import FileType
from malscope.core.modelkeys import TEXT
from malscope.core.models import ChildSummary, ExtractionRecord, LimitEvent, Location
from malscope.core.parsed import TextString, TextView
from malscope.testing import make_check_context

F = FileType
HIT, PASSED = CheckStatus.HIT, CheckStatus.PASSED


def run(
    fn: Callable[..., CheckOutcome], real: FileType, data: bytes = b"", **kw: Any
) -> CheckOutcome:
    """Run a check with a test context; ``check_id`` comes from the spec."""
    spec = fn.__malscope_spec__  # type: ignore[attr-defined]
    return fn(make_check_context(real, data, check_id=spec.id, **kw))


def text(value: str) -> dict[Any, Any]:
    return {TEXT: TextView(text=value)}


def strings(*items: tuple[str, int]) -> dict[Any, Any]:
    ts = tuple(TextString(v, o, "ascii") for v, o in items)
    return {TEXT: TextView(text="\n".join(v for v, _ in items), strings=ts)}


def min_pe(e_lfanew: int = 0x80) -> bytes:
    """Tiny DOS+PE header (not a runnable image)."""
    dos = bytearray(b"MZ" + b"\x00" * 0x3A + struct.pack("<I", e_lfanew))
    dos += b"\x00" * (e_lfanew - len(dos))
    return bytes(dos) + b"PE\x00\x00" + b"\x00" * 60


def sev(out: CheckOutcome) -> Severity | None:
    return out.drafts[0].severity


# --- GEN-001 ---------------------------------------------------------------
def test_gen001_exe_as_pdf_is_high() -> None:
    out = run(g001.gen_extension_mismatch, F.PE_EXE, name="report.pdf")
    assert out.status is HIT and sev(out) is Severity.HIGH
    assert "claimed=.pdf, real=pe_exe" in out.drafts[0].evidence[0].value


def test_gen001_medium_and_negative() -> None:
    out = run(g001.gen_extension_mismatch, F.IMAGE, name="x.pdf")
    assert out.status is HIT and sev(out) is None
    assert run(g001.gen_extension_mismatch, F.PDF, name="report.pdf").status is PASSED
    assert run(g001.gen_extension_mismatch, F.RTF, name="old.doc").status is PASSED
    assert run(g001.gen_extension_mismatch, F.PE_EXE, name="noext").status is PASSED


# --- GEN-002 ---------------------------------------------------------------
def test_gen002_double_extension() -> None:
    out = run(g002.gen_double_extension, F.PE_EXE, name="invoice.pdf.exe")
    assert out.status is HIT and sev(out) is Severity.HIGH
    med = run(g002.gen_double_extension, F.ZIP, name="report.pdf.zip")
    assert med.status is HIT and sev(med) is None
    assert run(g002.gen_double_extension, F.GZIP, name="backup.tar.gz").status is PASSED
    assert run(g002.gen_double_extension, F.PDF, name="report.pdf").status is PASSED


# --- GEN-003 ---------------------------------------------------------------
def test_gen003_rtlo_from_escaped_display_name() -> None:
    out = run(g003.gen_bidi_invisible_name, F.PE_EXE, name="report\\u{202E}fdp.exe")
    assert out.status is HIT and sev(out) is None
    values = [e.value for e in out.drafts[0].evidence]
    assert "name contains \\u{202E}" in values
    assert any(v.startswith("rendered name: reportexe.pdf") for v in values)


def test_gen003_rlm_only_is_medium_and_negative() -> None:
    out = run(g003.gen_bidi_invisible_name, F.PDF, name="א‏.pdf")
    assert out.status is HIT and sev(out) is Severity.MEDIUM
    assert run(g003.gen_bidi_invisible_name, F.PDF, name="normal.pdf").status is PASSED


# --- GEN-004 ---------------------------------------------------------------
def test_gen004_padding_boundary() -> None:
    hit = run(g004.gen_name_padding, F.PE_EXE, name="report.pdf" + " " * 5 + ".exe")
    assert hit.status is HIT and sev(hit) is Severity.HIGH
    assert (
        run(g004.gen_name_padding, F.PE_EXE, name="report.pdf" + " " * 3 + ".exe").status is PASSED
    )
    med = run(g004.gen_name_padding, F.PDF, name="a" + "_" * 6 + ".pdf")
    assert med.status is HIT and sev(med) is None


# --- GEN-005 ---------------------------------------------------------------
def test_gen005_cyrillic_extension() -> None:
    out = run(g005.gen_homoglyph_extension, F.PE_EXE, name="report.\u0435xe")
    assert out.status is HIT
    assert any("folded extension .exe" in e.value for e in out.drafts[0].evidence)


def test_gen005_negative_cyrillic_stem_latin_ext() -> None:
    assert run(g005.gen_homoglyph_extension, F.PDF, name="отчет.pdf").status is PASSED


# --- GEN-006 ---------------------------------------------------------------
def test_gen006_risky_extension() -> None:
    assert run(g006.gen_risky_extension, F.LNK, name="a.lnk").status is HIT
    assert run(g006.gen_risky_extension, F.PE_EXE, name="a.exe").status is PASSED


# --- GEN-007 ---------------------------------------------------------------
def test_gen007_png_pe_polyglot_is_high() -> None:
    data = b"\x89PNG\r\n\x1a\n" + b"\x00" * 200 + min_pe()
    out = run(g007.gen_polyglot, F.IMAGE, data)
    assert out.status is HIT and sev(out) is Severity.HIGH
    assert out.drafts[0].evidence[0].value == "pe signature at offset 0xd0"


def test_gen007_installer_suppresses_escalation_and_negative() -> None:
    data = b"\x89PNG\r\n\x1a\n" + b"\x00" * 200 + min_pe()
    out = run(g007.gen_polyglot, F.IMAGE, data, features=ArtifactFeatures(installer="NSIS"))
    assert out.status is HIT and sev(out) is None
    assert (
        run(g007.gen_polyglot, F.IMAGE, b"\x89PNG\r\n\x1a\n" + b"MZ" + b"\x00" * 100).status
        is PASSED
    )


def test_gen007_child_offsets_excluded() -> None:
    data = b"\x89PNG\r\n\x1a\n" + b"\x00" * 200 + min_pe()
    child = ChildSummary(
        "A-0002",
        "0" * 64,
        F.PE_EXE,
        200,
        "x",
        ExtractionRecord("carve", "1", Location(LocationKind.OFFSET, offset=0xD0, length=200)),
    )
    assert run(g007.gen_polyglot, F.IMAGE, data, children=(child,)).status is PASSED


# --- GEN-008 ---------------------------------------------------------------
def png(trailing: bytes = b"") -> bytes:
    from tests.fixtures.builders import text as tb

    return tb.make_png(trailing)


def test_gen008_png_trailing_boundary_and_escalation() -> None:
    assert run(g008.gen_trailing_data, F.IMAGE, png(b"A" * 16)).status is PASSED
    low = run(g008.gen_trailing_data, F.IMAGE, png(b"A" * 17))
    assert low.status is HIT and sev(low) is None
    zipped = run(g008.gen_trailing_data, F.IMAGE, png(b"PK\x03\x04" + b"\x00" * 40))
    assert zipped.status is HIT and sev(zipped) is Severity.MEDIUM


def test_gen008_zip_and_gzip_end() -> None:
    from tests.fixtures.builders import zip as zb

    clean = zb.make_zip([zb.ZipEntrySpec("a.txt", b"hello")])
    assert run(g008.gen_trailing_data, F.ZIP, clean).status is PASSED
    assert run(g008.gen_trailing_data, F.ZIP, clean + b"Z" * 64).status is HIT
    gz = gzip.compress(b"x" * 1000, mtime=0)
    assert run(g008.gen_trailing_data, F.GZIP, gz).status is PASSED
    assert run(g008.gen_trailing_data, F.GZIP, gz + b"T" * 40).status is HIT


# --- GEN-009 ---------------------------------------------------------------
def test_gen009_embedded_pe_in_data() -> None:
    out = run(g009.gen_embedded_pe, F.UNKNOWN, b"\x00" * 300 + min_pe())
    assert out.status is HIT
    assert out.drafts[0].evidence[0].value == "pe signature at offset 0x12c"


def test_gen009_negative_bad_lfanew_and_own_header() -> None:
    assert run(g009.gen_embedded_pe, F.UNKNOWN, b"\x00" * 300 + min_pe(0x500)).status is PASSED
    assert run(g009.gen_embedded_pe, F.PE_EXE, min_pe()).status is PASSED


# --- GEN-010 ---------------------------------------------------------------
def test_gen010_thresholds() -> None:
    from tests.fixtures.builders.text import deterministic_bytes

    assert run(g010.gen_global_entropy, F.UNKNOWN, deterministic_bytes(8192)).status is HIT
    assert run(g010.gen_global_entropy, F.UNKNOWN, b"A" * 8192).status is PASSED
    assert (
        run(g010.gen_global_entropy, F.UNKNOWN, deterministic_bytes(1000)).status is PASSED
    )  # < 1 KB


# --- GEN-011 ---------------------------------------------------------------
def test_gen011_local_peak_boundary() -> None:
    from tests.fixtures.builders.text import deterministic_bytes

    peak = b"\x00" * 65536 + deterministic_bytes(32768) + b"\x00" * 65536
    out = run(g011.gen_local_entropy, F.UNKNOWN, peak)
    assert out.status is HIT and "region offset=0x10000" in out.drafts[0].evidence[0].value
    short = b"\x00" * 65536 + deterministic_bytes(12288) + b"\x00" * 65536
    assert run(g011.gen_local_entropy, F.UNKNOWN, short).status is PASSED


# --- GEN-012 ---------------------------------------------------------------
def test_gen012_parse_errors() -> None:
    feats = ArtifactFeatures(parse_errors={"pdf": "xref not found"})
    out = run(g012.gen_corrupt_file, F.PDF, features=feats)
    assert out.status is HIT and out.drafts[0].evidence[0].value == "pdf: xref not found"
    assert run(g012.gen_corrupt_file, F.PDF).status is PASSED


# --- GEN-013 ---------------------------------------------------------------
def test_gen013_padding_ratio_boundary() -> None:
    params = ScanSettings(params={"GEN-013": {"min_ratio_run": 64 * 1024, "block_size": 4096}})
    head = b"\x01\x02\x03" * 30000
    hit = run(g013.gen_binary_padding, F.PE_EXE, head + b"\x00" * 100_000, settings=params)
    assert hit.status is HIT and sev(hit) is Severity.HIGH
    miss = run(
        g013.gen_binary_padding,
        F.PE_EXE,
        bytes(range(256)) * 400 + b"\x00" * 40_960,
        settings=params,
    )
    assert miss.status is PASSED


def test_gen013_iso_stays_medium() -> None:
    params = ScanSettings(params={"GEN-013": {"min_ratio_run": 64 * 1024, "block_size": 4096}})
    out = run(g013.gen_binary_padding, F.ISO, b"\x00" * 200_000, settings=params)
    assert out.status is HIT and sev(out) is None


# --- GEN-014 ---------------------------------------------------------------
def test_gen014_eicar() -> None:
    assert run(g014.gen_eicar, F.TEXT, b"xx" + EICAR).status is HIT
    assert run(g014.gen_eicar, F.TEXT, EICAR[:-1]).status is PASSED


# --- GEN-015 ---------------------------------------------------------------
def test_gen015_installer_signatures() -> None:
    out = run(g015.gen_installer, F.PE_EXE, b"\x00" * 64 + b"\xef\xbe\xad\xdeNullsoftInst")
    assert out.status is HIT and out.drafts[0].evidence[0].value == "packager=NSIS"
    assert run(g015.gen_installer, F.PE_EXE, b"plain").status is PASSED


# --- GEN-016 ---------------------------------------------------------------
def test_gen016_encoded_pe_variants() -> None:
    for sample in (
        "x = 'TVqQAAMAAAAEAAAA'",
        "AAAAEAAAAMAAQqVT",
        "0x4D, 0x5A, 0x90, 0x00, 0x03, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00",
        "77,90,144,0,3,0",
    ):
        assert run(g016.gen_encoded_pe, F.TEXT, models=text(sample)).status is HIT, sample
    assert run(g016.gen_encoded_pe, F.TEXT, models=text("hello world")).status is PASSED


# --- GEN-017 ---------------------------------------------------------------
def test_gen017_base64_pe_blob_is_high_and_aligns_gen016() -> None:
    blob = base64.b64encode(min_pe() + b"\x00" * 3000).decode()
    out = run(g017.gen_decoded_blob, F.TEXT, models=text("var a = '" + blob + "';"))
    assert out.status is HIT and sev(out) is Severity.HIGH
    values = [e.value for e in out.drafts[0].evidence]
    assert any("decodes via b64 to pe" in v for v in values)
    assert any(v.startswith("base64 PE header: ") for v in values)


def test_gen017_gzip_layer_and_boundary() -> None:
    gz = base64.b64encode(
        gzip.compress(min_pe() + b"\x00" * 4000, mtime=0) + bytes(range(256)) * 8
    ).decode()
    assert run(g017.gen_decoded_blob, F.TEXT, models=text(gz)).status is HIT
    short = base64.b64encode(b"\x11" * 1500).decode()  # 2000 chars < 2048
    assert run(g017.gen_decoded_blob, F.TEXT, models=text(short)).status is PASSED
    img = "data:image/png;base64," + base64.b64encode(b"\x22" * 3000).decode()
    assert run(g017.gen_decoded_blob, F.TEXT, models=text(img)).status is PASSED


# --- GEN-018 ---------------------------------------------------------------
def test_gen018_xor_pe() -> None:
    plain = bytearray(min_pe())
    stub = b"This program cannot be run in DOS mode"
    plain[0x4E : 0x4E + len(stub)] = stub
    xored = bytes(b ^ 0x5A for b in plain)
    out = run(g018.gen_xor_pe, F.UNKNOWN, b"\x00" * 100 + xored)
    assert (
        out.status is HIT and out.drafts[0].evidence[0].value == "xor:0x5a PE header at offset 0x64"
    )
    assert run(g018.gen_xor_pe, F.UNKNOWN, b"\x00" * 100 + bytes(plain)).status is PASSED


# --- GEN-020 ---------------------------------------------------------------
def test_gen020_requires_yara_and_severity_mapping() -> None:
    spec = g020.gen_yara.__malscope_spec__  # type: ignore[attr-defined]
    assert spec.requires == ("yara-python",)
    assert not is_available("yara-python")  # engine -> skipped:missing_dependency
    assert g020.rule_severity({"class": "family"}) is Severity.CRITICAL
    assert g020.rule_severity({"score": 65}) is Severity.HIGH
    assert g020.rule_severity({}) is Severity.MEDIUM


# --- GEN-021 / 022 / 023 -----------------------------------------------------
def test_gen021_coverage_gap() -> None:
    out = run(g021.gen_no_type_pack, F.APK, features=ArtifactFeatures(type_pack_available=False))
    assert out.status is HIT and out.drafts[0].evidence[0].value == "type=apk, missing_pack=APK"
    assert (
        run(
            g021.gen_no_type_pack, F.UNKNOWN, features=ArtifactFeatures(type_pack_available=False)
        ).status
        is PASSED
    )
    assert run(g021.gen_no_type_pack, F.PDF).status is PASSED


def test_gen022_limit_events() -> None:
    feats = ArtifactFeatures(limit_events=(LimitEvent(LimitName.DEPTH, 8, 9),))
    out = run(g022.gen_limit_reached, F.ZIP, features=feats)
    assert (
        out.status is HIT
        and out.drafts[0].evidence[0].value == "limit=depth threshold=8 observed=9"
    )
    assert run(g022.gen_limit_reached, F.ZIP).status is PASSED


def test_gen023_keyword_masked() -> None:
    settings = ScanSettings(targeting_keywords=("acmecorp",))
    out = run(
        g023.gen_targeting_keyword,
        F.TEXT,
        models=text("login to ACMECorp portal"),
        settings=settings,
    )
    assert out.status is HIT and out.drafts[0].evidence[0].value == "<org-keyword:1>"
    assert "acme" not in repr(out).lower()
    assert (
        run(g023.gen_targeting_keyword, F.TEXT, models=text("nothing"), settings=settings).status
        is PASSED
    )


@pytest.mark.parametrize("value", ["x" * 10])
def test_strings_offsets_map_to_file(value: str) -> None:
    out = run(
        g016.gen_encoded_pe, F.PE_EXE, models=strings(("abc", 10), ("TVqQAAMAAAAEAAAA", 0x400))
    )
    assert out.drafts[0].evidence[0].offsets == (0x400,)
