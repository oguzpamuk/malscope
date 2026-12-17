"""Write a deterministic, harmless fixture set to ``tests/fixtures/generated/`` (never committed).

Usage::

    python tests/fixtures/build_fixtures.py [--out DIR]

Script-like fixtures get a ``.fixture`` suffix so they are never executable by
association. Bomb fixtures are written only in compressed form.
"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Callable
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from tests.fixtures.builders import elf, iso, lnk, ole, ooxml, pdf, pe, rtf, text, zip

EICAR = zip.EICAR


def fixture_set() -> dict[str, Callable[[], bytes]]:
    """Name -> builder callable for every generated fixture."""
    lolbin_lnk = {
        "args": " " * 300 + "-w hidden -c Write-Output malscope-test",
        "show_cmd": 7,
        "icon": "\\\\203.0.113.10\\icons\\pdf.ico",
    }
    return {
        "pe/min_x86.exe": lambda: pe.make_min_pe(),
        "pe/min_x64.dll": lambda: pe.make_min_pe(
            is_64bit=True, dll=True, exports=[pe.ExportSpec("ReflectiveLoader")]
        ),
        "pe/upx_rwx.exe": lambda: pe.make_min_pe(
            sections=[
                pe.SectionSpec("UPX0", pe.RWX, b"", 0x100000, 0),
                pe.SectionSpec("UPX1", pe.RX),
            ]
        ),
        "pe/injection_imports.exe": lambda: pe.make_min_pe(
            imports={
                "kernel32.dll": [
                    "OpenProcess",
                    "VirtualAllocEx",
                    "WriteProcessMemory",
                    "CreateRemoteThread",
                ]
            }
        ),
        "pe/tls_overlay_resource.exe": lambda: pe.make_min_pe(
            tls_callbacks=[0x1000],
            overlay=b"PK\x03\x04" + b"\x00" * 2048,
            resources=[pe.ResourceSpec(10, 101, pe.make_min_pe())],
            version_info={
                "CompanyName": "Microsoft Corporation",
                "OriginalFilename": "svchost.exe",
            },
        ),
        "pe/signed_after_cert.exe": lambda: pe.make_min_pe(
            certificate=pe.make_fake_certificate(), after_certificate=b"X" * 64
        ),
        "net/reflective_loader.exe": lambda: pe.make_min_dotnet(
            pe.DotnetSpec(
                member_refs=[
                    ("System.Reflection", "Assembly", "Load"),
                    # ANL-24: NET-006 needs the SmtpClient MemberRef besides the strings.
                    ("System.Net.Mail", "SmtpClient", ".ctor"),
                ],
                user_strings=[
                    "smtp.example.invalid",
                    "587",
                    "user@example.invalid",
                    "malscope-test-pw1",  # NET-006 needs the password literal too
                ],
                pinvoke=[("kernel32.dll", "VirtualAlloc")],
            )
        ),
        "elf/rwx_preload.so": lambda: elf.make_min_elf(
            e_type=elf.ET_DYN,
            load_flags=7,
            needed=["libdl.so.2"],
            dynsym=[("readdir", True), ("fopen", True), ("accept", True), ("dlsym", False)],
            rodata=b"/etc/ld.so.preload\x00/dev/tcp/203.0.113.5/4444\x00",
        ),
        "elf/no_sections": lambda: elf.make_min_elf(strip_sections=True),
        "off/autoopen.doc": lambda: ole.make_ole_doc(
            vba_modules={"Module1": 'Sub AutoOpen()\n  MsgBox "malscope-test"\nEnd Sub\n'}
        ),
        "off/ole10native.doc": lambda: ole.make_ole_doc(
            extra_streams={"ObjectPool/_1/\x01Ole10Native": ole.make_ole10native("test.exe", EICAR)}
        ),
        "off/xlm_hidden.xls": lambda: ole.make_ole_xls(
            [("Sheet1", 0, 0), ("Macro1", 1, 2)], auto_open=True
        ),
        "off/encrypted.doc": lambda: ole.make_ole_doc(encrypted_package=True),
        "off/autoopen.docm": lambda: ooxml.make_ooxml(
            "docm", vba_modules={"Module1": "Sub AutoOpen()\nEnd Sub\n"}
        ),
        "off/remote_template.docx": lambda: ooxml.make_ooxml(
            "docx", remote_template="http://template.example.invalid/t.dotm"
        ),
        "off/follina.docx": lambda: ooxml.make_ooxml(
            "docx",
            external_rels=[("word/document.xml", "oleObject", "mhtml:http://x.example.invalid/!x")],
        ),
        "off/dde.docx": lambda: ooxml.make_ooxml("docx", dde="DDEAUTO malscope-test.invalid.exe"),
        "off/xxe.docx": lambda: ooxml.make_ooxml("docx", xxe_part="word/document.xml"),
        "rtf/equation.rtf": lambda: rtf.make_rtf(
            objects=[rtf.RtfObjectSpec("Equation.3", ole.make_equation_object())]
        ),
        "rtf/ole2link.rtf": lambda: rtf.make_rtf(
            objects=[
                rtf.RtfObjectSpec(
                    "OLE2Link",
                    rtf.URL_MONIKER_CLSID + "http://x.example.invalid/a.hta".encode("utf-16-le"),
                    hex_noise=True,
                )
            ]
        ),
        "pdf/openaction_js.pdf": lambda: pdf.make_pdf(open_action_js="app.alert('malscope-test')"),
        "pdf/launch.pdf": lambda: pdf.make_pdf(
            launch=("malscope-test.invalid.exe", "/c echo test")
        ),
        "pdf/embedded.pdf": lambda: pdf.make_pdf(embedded_files=[("test.exe", EICAR)]),
        "pdf/obfuscated_names.pdf": lambda: pdf.make_pdf(
            javascript="var s = unescape('%u0c0c%u0c0c');", obfuscate_names=True, extra_updates=3
        ),
        "lnk/lolbin_padding.lnk": lambda: lnk.make_lnk(**lolbin_lnk),
        "lnk/appended.lnk": lambda: lnk.make_lnk(append=zip.make_zip([("eicar.txt", EICAR)])),
        "arc/traversal.zip": lambda: zip.make_zip(
            [zip.ZipEntrySpec("../../Startup/malscope-test.txt", b"malscope-test")]
        ),
        "arc/encrypted_flag.zip": lambda: zip.make_zip(
            [zip.ZipEntrySpec("invoice.exe", b"x", encrypted=True)]
        ),
        "arc/bomb_20mb.zip": lambda: zip.make_zip_bomb(20 * 1024 * 1024),
        "arc/double_ext.zip": lambda: zip.make_zip(
            [("a.pdf ", b"x"), ("a.pdf /a.pdf .cmd", b"echo malscope-test")]
        ),
        "arc/hidden_loader.iso": lambda: iso.make_iso(
            [
                iso.IsoFileSpec("PAYLOAD.DLL", pe.make_min_pe(dll=True), hidden=True),
                ("INVOICE.LNK", lnk.make_lnk(**lolbin_lnk)),
            ]
        ),
        "htm/smuggling.html": lambda: text.make_html_smuggling(
            zip.make_zip([("eicar.txt", EICAR)])
        ),
        "htm/clickfix.html": text.make_clickfix_html,
        "htm/phish.html": text.make_phish_form,
        "htm/onload.svg": text.make_svg_script,
        "win/webdav.url": text.make_url_file,
        "win/unc.scf": text.make_scf,
        "win/webdav.library-ms": text.make_library_ms,
        "win/grimresource.msc": text.make_msc,
        "gen/png_pe_polyglot.png": lambda: text.make_png(b"\x00" * 200 + pe.make_min_pe()),
        "str/strings_fixture.bin": text.make_strings_fixture,
        **{
            f"scr/sample.{lang}.fixture": (lambda lang=lang: text.make_script(lang))
            for lang in text.SCRIPTS
        },
    }


def build(out: Path) -> list[Path]:
    """Write every fixture below ``out`` and return the written paths."""
    written = []
    for name, make in sorted(fixture_set().items()):
        path = out / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(make())
        written.append(path)
    return written


def main(argv: list[str] | None = None) -> int:
    """CLI entry point."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=Path(__file__).parent / "generated")
    args = parser.parse_args(argv)
    paths = build(args.out)
    print(f"{len(paths)} fixtures written to {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
