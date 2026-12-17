"""Byte-level tests: WP-2 builders -> stdlib analyzers -> WP-3 checks (no sample is executed)."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from tests.fixtures.builders import elf, pe, text

from malscope.analyzers.builtin import LocalModelProvider, make_artifact_for
from malscope.checks.elf import elf_001_rwx_segment, elf_007_reverse_shell
from malscope.checks.gen import gen_009_embedded_pe, gen_016_encoded_pe
from malscope.checks.net import net_002_reflective_load, net_004_pinvoke_native_api
from malscope.checks.pe import (
    pe_001_packer_section,
    pe_005_rwx_section,
    pe_010_injection_apis,
    pe_023_versioninfo_spoof,
    pe_026_overlay,
    pe_028_unsigned,
)
from malscope.checks.str import (
    str_002_ip_url,
    str_009_dangerous_uri_scheme,
    str_013_inhibit_recovery,
)
from malscope.core.check import CheckOutcome
from malscope.core.context import ArtifactFeatures, ByteView, CheckContext, ScanSettings
from malscope.core.enums import CheckStatus, Severity
from malscope.core.models import ArtifactNode
from malscope.safety.limits import Budget, Limits
from malscope.testing import NullPatternSource

HIT, PASSED = CheckStatus.HIT, CheckStatus.PASSED


def run(fn: Callable[..., CheckOutcome], data: bytes, name: str = "sample.bin") -> CheckOutcome:
    """Real type detection + real analyzers, as the worker would do."""
    art = make_artifact_for(data, name)
    lim = Limits()
    spec: Any = fn.__malscope_spec__  # type: ignore[attr-defined]
    assert spec.applies(art.real_type, is_root=True), (spec.id, art.real_type)
    ctx = CheckContext(
        artifact=art,
        node=ArtifactNode("N-0001", art.id, None, 0, name),
        data=ByteView(data),
        features=ArtifactFeatures(),
        children=(),
        settings=ScanSettings(),
        limits=lim,
        budget=Budget(lim),
        patterns=NullPatternSource(),
        _models=LocalModelProvider(art, data, lim),
        check_id=spec.id,
    )
    return fn(ctx)


def test_pe_upx_rwx_bytes() -> None:
    data = pe.make_min_pe(sections=[pe.SectionSpec("UPX1", pe.RWX, b"\xc3")])
    assert run(pe_005_rwx_section.pe_rwx_section, data).drafts[0].severity is Severity.HIGH
    assert run(pe_001_packer_section.pe_packer_section, data).status is HIT
    clean = pe.make_min_pe()
    assert run(pe_005_rwx_section.pe_rwx_section, clean).status is PASSED


def test_pe_injection_imports_bytes() -> None:
    imports = {
        "kernel32.dll": [
            "OpenProcess",
            "VirtualAllocEx",
            "WriteProcessMemory",
            "CreateRemoteThread",
        ]
    }
    assert (
        run(pe_010_injection_apis.pe_injection_apis, pe.make_min_pe(imports=imports)).status is HIT
    )
    assert run(pe_010_injection_apis.pe_injection_apis, pe.make_min_pe()).status is PASSED


def test_pe_versioninfo_and_signature_bytes() -> None:
    data = pe.make_min_pe(version_info={"CompanyName": "Microsoft Corporation"})
    out = run(pe_023_versioninfo_spoof.pe_versioninfo_spoof, data)
    assert out.status is HIT and out.drafts[0].severity is Severity.HIGH
    assert run(pe_028_unsigned.pe_unsigned, data).status is HIT
    signed = pe.make_min_pe(certificate=pe.make_fake_certificate())
    assert run(pe_028_unsigned.pe_unsigned, signed).status is PASSED


def test_pe_overlay_bytes() -> None:
    data = pe.make_min_pe(overlay=b"PK\x03\x04" + b"\x00" * 2048)
    out = run(pe_026_overlay.pe_overlay, data)
    assert out.status is HIT and out.drafts[0].severity is Severity.HIGH
    assert run(pe_026_overlay.pe_overlay, pe.make_min_pe()).status is PASSED


def test_gen_png_pe_polyglot_bytes() -> None:
    data = text.make_png(b"\x00" * 64 + pe.make_min_pe())
    assert run(gen_009_embedded_pe.gen_embedded_pe, data, "x.png").status is HIT


def test_gen_base64_pe_in_script_bytes() -> None:
    import base64

    body = b"$b = '" + base64.b64encode(pe.make_min_pe()) + b"'\n"
    assert run(gen_016_encoded_pe.gen_encoded_pe, body, "a.txt").status is HIT


def test_elf_bytes() -> None:
    rwx = elf.make_min_elf(load_flags=7, rodata=b"/dev/tcp/203.0.113.5/4444\x00")
    assert run(elf_001_rwx_segment.elf_rwx_segment, rwx).status is HIT
    assert run(elf_007_reverse_shell.elf_reverse_shell, rwx).status is HIT
    clean = elf.make_min_elf()
    assert run(elf_001_rwx_segment.elf_rwx_segment, clean).status is PASSED


def test_dotnet_bytes() -> None:
    spec = pe.DotnetSpec(
        member_refs=(("System.Reflection", "Assembly", "Load"),),
        pinvoke=(("kernel32.dll", "VirtualAlloc"),),
    )
    data = pe.make_min_dotnet(spec)
    assert run(net_002_reflective_load.net_reflective_load, data).status is HIT
    assert run(net_004_pinvoke_native_api.net_pinvoke_native_api, data).status is HIT
    assert run(net_002_reflective_load.net_reflective_load, pe.make_min_dotnet()).status is PASSED


def test_strings_fixture_bytes() -> None:
    data = text.make_strings_fixture()
    for fn in (
        str_002_ip_url.str_ip_url,
        str_009_dangerous_uri_scheme.str_dangerous_uri_scheme,
        str_013_inhibit_recovery.str_inhibit_recovery,
    ):
        assert run(fn, data, "strings_fixture.bin").status is HIT, fn.__name__
