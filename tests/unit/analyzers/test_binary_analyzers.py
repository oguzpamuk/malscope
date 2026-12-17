"""PE (stdlib backend), .NET metadata and ELF analyzers: correct / corrupt / truncated / limit."""

from __future__ import annotations

import pytest
from tests.fixtures.builders import elf, pe

from malscope.analyzers.builtin import LocalModelProvider, analyze_bytes, make_artifact_for
from malscope.analyzers.pe import normalize_import
from malscope.core.errors import ParseFailed
from malscope.core.filetypes import FileType as F
from malscope.core.modelkeys import DOTNET, ELF, PE


def _pe(data: bytes, hint: F | None = None):
    return analyze_bytes(PE, data, type_hint=hint)


@pytest.mark.parametrize("is64", [False, True])
def test_pe_full_fields(is64: bool):
    data = pe.make_min_pe(
        is_64bit=is64,
        imports={"kernel32.dll": ["VirtualAllocEx", "CreateProcessW", 17]},
        delay_imports={"user32.dll": ["MessageBoxA"]},
        exports=[pe.ExportSpec("ReflectiveLoader"), pe.ExportSpec("Fwd", forwarder="NTDLL.RtlFoo")],
        tls_callbacks=[0x1000, 0x1010],
        version_info={"CompanyName": "Microsoft Corporation", "OriginalFilename": "svchost.exe"},
        manifest='<assembly><requestedExecutionLevel level="requireAdministrator"/></assembly>',
        pdb_path="C:\\Users\\dev\\stealer\\Release\\stub.pdb",
        repro=True,
        rich_header=[(0x104, 30000, 3), (0x105, 30001, 7)],
        certificate=pe.make_fake_certificate(("Malscope Test Signer", "Malscope CA")),
        overlay=b"PK\x03\x04" + b"z" * 100,
        resources=[
            pe.ResourceSpec(10, 101, pe.make_min_pe()),
            pe.ResourceSpec("CUSTOM", "NAMED", b"x" * 10),
        ],
        checksum="valid",
        timestamp=0x12345678,
        linker_version=(14, 2),
    )
    m = _pe(data)
    assert m.is_64bit is is64 and m.machine == (0x8664 if is64 else 0x14C)
    assert [s.name for s in m.sections] == [".text", ".rdata", ".rsrc"]
    assert m.sections[0].is_executable and not m.sections[0].is_writable
    assert {i.name_norm for i in m.imports} == {
        "virtualallocex",
        "createprocess",
        None,
        "messagebox",
    }
    assert any(i.ordinal == 17 for i in m.imports) and any(i.delay_load for i in m.imports)
    assert m.exports[0].name == "ReflectiveLoader" and m.exports[0].rva == 0x1000
    assert m.exports[1].forwarder == "NTDLL.RtlFoo"
    assert m.has_tls_callbacks and m.tls_callbacks == (0x1000, 0x1010)
    assert m.version_info["CompanyName"] == "Microsoft Corporation"
    assert "requireAdministrator" in (m.manifest or "")
    assert m.pdb_path and m.pdb_path.endswith("stub.pdb")
    assert m.debug_entry_types == (2, 16) and m.directory_timestamps["debug"] == 0x12345678
    assert m.rich_header == ((0x104, 30000, 3), (0x105, 30001, 7))
    assert (
        m.is_signed
        and m.certificate_length
        and m.signer_common_names == ("Malscope Test Signer", "Malscope CA")
    )
    assert m.overlay_offset is not None and m.overlay_size >= 104
    rc = next(r for r in m.resources if r.type_name == "RT_RCDATA")
    assert data[rc.offset : rc.offset + 2] == b"MZ" and rc.name == "101" and rc.language == 1033
    assert any(r.type_name == "CUSTOM" and r.name == "NAMED" for r in m.resources)
    assert m.checksum == m.computed_checksum and m.imphash and m.linker_major == 14
    assert not m.is_dotnet and m.native is None


def test_pe_flags_dll_driver_dotnet():
    assert _pe(pe.make_min_pe(dll=True)).is_dll
    assert _pe(pe.make_min_pe(subsystem=1)).is_driver
    assert _pe(pe.make_min_dotnet()).is_dotnet


def test_normalize_import():
    assert normalize_import("CreateProcessA") == "createprocess"
    assert normalize_import("VirtualAllocEx") == "virtualallocex"
    assert normalize_import("RegSetValueExW") == "regsetvalueex"
    assert normalize_import("LoadLibraryW") == "loadlibrary"
    assert normalize_import("WSASend") == "wsasend"


@pytest.mark.security
def test_pe_lying_section_count_is_clamped():  # ST-12
    m = _pe(pe.make_min_pe(declared_sections=0xFFFF))
    assert len(m.sections) < 64 and "section_count_clamped" in m.warnings


@pytest.mark.parametrize("cut", [0x40, 0x90])
def test_pe_truncated_raises_parse_failed(cut: int):
    with pytest.raises(ParseFailed):
        _pe(pe.make_min_pe(imports={"k.dll": ["A"]})[:cut], F.PE_EXE)


@pytest.mark.parametrize("cut", [0x110, 0x150, 0x300])
def test_pe_truncated_tail_degrades_with_warning(cut: int):
    m = _pe(pe.make_min_pe(imports={"k.dll": ["A"]})[:cut], F.PE_EXE)
    assert "truncated_headers" in m.warnings or m.imports == ()


def test_pe_corrupt_signature():
    data = bytearray(pe.make_min_pe())
    lfanew = int.from_bytes(data[0x3C:0x40], "little")
    data[lfanew : lfanew + 2] = b"XX"
    with pytest.raises(ParseFailed):
        _pe(bytes(data), F.PE_EXE)


def test_pe_unmapped_directories_do_not_crash():
    data = bytearray(pe.make_min_pe(imports={"k.dll": ["A"]}))
    lfanew = int.from_bytes(data[0x3C:0x40], "little")
    dd = lfanew + 24 + 96
    data[dd + 8 : dd + 16] = (0x7FFFFFF0).to_bytes(4, "little") * 2  # import dir far outside
    m = _pe(bytes(data), F.PE_EXE)
    assert m.imports == ()


def test_dotnet_metadata():
    spec = pe.DotnetSpec(
        member_refs=[("System.Reflection", "Assembly", "Load")],
        user_strings=["smtp.example.invalid", "587"],
        resources=[("payload", b"Z" * 100)],
        pinvoke=[("kernel32.dll", "VirtualAlloc")],
        typelib_guid="12345678-1234-1234-1234-123456789abc",
        type_defs=[("Stub", "Settings")],
    )
    data = pe.make_min_dotnet(spec)
    m = analyze_bytes(DOTNET, data)
    assert m.runtime_version == "v4.0.30319" and m.assembly_name == "MalscopeTest"
    assert "System.Reflection.Assembly::Load" in m.member_refs
    assert m.user_strings == ("smtp.example.invalid", "587")
    assert m.pinvoke == (("kernel32.dll", "VirtualAlloc"),) and "VirtualAlloc" in m.method_defs
    name, off, size = m.resources[0]
    assert name == "payload" and data[off : off + size] == b"Z" * 100
    assert m.typelib_guid == "12345678-1234-1234-1234-123456789abc"
    assert "Stub.Settings" in m.type_defs and m.stream_names[0] == "#~"
    assert any(a.endswith("GuidAttribute") for a in m.custom_attributes)


def test_dotnet_corrupt_metadata():
    data = bytearray(pe.make_min_dotnet())
    pos = data.find(b"BSJB")
    data[pos : pos + 4] = b"XXXX"
    art = make_artifact_for(bytes(data), type_hint=F.DOTNET)
    with pytest.raises(ParseFailed):
        LocalModelProvider(art, bytes(data)).get(DOTNET)


@pytest.mark.parametrize("is64", [True, False])
def test_elf_fields(is64: bool):
    m = analyze_bytes(
        ELF,
        elf.make_min_elf(
            is_64bit=is64,
            needed=["libdl.so.2"],
            rpath="$ORIGIN/lib",
            runpath="/opt/x",
            dynsym=[("readdir", True), ("dlsym", False)],
            exec_stack=True,
            load_flags=7,
            modinfo={"license": "GPL", "vermagic": "6.1"},
        ),
    )
    assert m.is_64bit is is64 and m.interpreter == "/lib64/ld-linux-x86-64.so.2"
    assert m.needed == ("libdl.so.2",) and set(m.rpath) == {"$ORIGIN/lib", "/opt/x"}
    assert m.dynsym_exports == ("readdir",) and m.dynsym_imports == ("dlsym",)
    assert m.has_exec_stack and any(s.p_type == 1 and s.flags == 7 for s in m.segments)
    assert ".modinfo" in m.section_names and m.modinfo["license"] == "GPL"


def test_elf_without_sections_and_bad_shstrndx():
    m = analyze_bytes(ELF, elf.make_min_elf(strip_sections=True, dynsym=[("fopen", True)]))
    assert m.section_count == 0 and m.shoff == 0 and m.dynsym_exports == ("fopen",)
    m = analyze_bytes(ELF, elf.make_min_elf(bad_shstrndx=True))
    assert m.shstrndx is not None and m.section_count is not None and m.shstrndx >= m.section_count


def test_elf_truncated():
    with pytest.raises(ParseFailed):
        analyze_bytes(ELF, elf.make_min_elf()[:20], type_hint=F.ELF)
