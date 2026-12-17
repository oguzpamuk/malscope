# Fixture builders (WP-2)

The generators under `tests/fixtures/builders/` use only the stdlib. They are harmless and deterministic (fixed timestamps; `text.deterministic_bytes` instead of random data). For byte-level check tests (WP-3/WP-4), generate the fixture **inside the test**. Do not commit binary files to the repository.

```python
from tests.fixtures.builders import pe, elf, ole, ooxml, lnk, pdf, rtf, zip, iso, text
```

Run tests from the project root with `python -m pytest ...`. `python -m` adds the working directory to `sys.path`, so the `tests.fixtures` package is found.

Rules (CAT §11.1): EICAR, `MALSCOPE-TEST-PAYLOAD` or the single bytes `C3`/`CC` are used instead of payloads. Hosts are `.invalid`, IPs are from the RFC 5737 ranges. The non-existent `malscope-test.invalid.exe` is used as a target file.

## Quick reference

| Module | Function | Important parameters | Typical check |
|---|---|---|---|
| `pe` | `make_min_pe(**kw)` | `is_64bit`, `dll`, `subsystem` (1=native/driver), `sections=[SectionSpec(name, characteristics, data, virtual_size, raw_size)]`, `imports={"kernel32.dll": ["VirtualAlloc", 17]}` (int = ordinal), `delay_imports`, `exports=[ExportSpec(name, rva, forwarder)]`, `tls_callbacks=[rva]`, `resources=[ResourceSpec(type_, name, data, lang)]`, `version_info={...}`, `manifest="<xml>"`, `overlay=b""`, `certificate=make_fake_certificate()`, `after_certificate=b""`, `rich_header=[(prod, build, count)]`, `rich_bad_checksum`, `pdb_path`, `repro`, `timestamp`, `checksum=int\|"valid"`, `dll_characteristics`, `linker_version`, `declared_sections` (false count, ST-12), `entry_point` | PE-*, GEN-009 |
| `pe` | `make_min_dotnet(DotnetSpec(...), **pe_kw)` | `assembly_name`, `type_defs=[(ns, name)]`, `member_refs=[(ns, type, member)]`, `user_strings`, `resources=[(name, bytes)]`, `pinvoke=[(dll, func)]`, `typelib_guid` | NET-* |
| `elf` | `make_min_elf(**kw)` | `is_64bit`, `e_type` (`ET_EXEC/ET_DYN/ET_REL`), `load_flags` (7 = RWX), `segments=[SegmentSpec]`, `interp`, `needed`, `rpath`, `runpath`, `soname`, `dynsym=[(name, defined)]` (defined = export), `rodata=b"..."` (strings), `modinfo={}`, `exec_stack`, `strip_sections`, `bad_shstrndx`, `append` | ELF-* |
| `ole` | `make_cfb(streams, storage_clsids=, root_clsid=)` | `{"Macros/VBA/dir": b"..."}`; intermediate storages are created automatically. Streams below 4096 bytes are written to the mini stream | OLE in general |
| `ole` | `make_ole_doc(vba_modules=, extra_streams=, summary={4: "author"}, encrypted_package=, pcode_size=)` | Word-97 style `.doc` | OFF-001..008, 016, 020 |
| `ole` | `make_ole_xls(sheets=[(name, type, vis)], auto_open=, filepass=)`, `make_biff_workbook(...)` | type 1 = XLM macro sheet; vis 1/2 = hidden/very hidden | OFF-008/017 |
| `ole` | `make_vba_streams(modules, prefix=, pcode_size=)`, `make_vba_project_bin(modules)`, `ovba_compress(data)` | MS-OVBA RLE compression | OFF-001..007 |
| `ole` | `make_ole10native(label, data)`, `make_ole_package_object(label, data)`, `make_equation_object()`, `make_compobj(prog_id)`, `make_property_set({pid: str})`, `make_cfb_with_fat_cycle()` | | OFF-013/014, ST-14 |
| `ooxml` | `make_ooxml(kind, ...)` | `kind` ∈ docx/docm/xlsx/xlsm/pptx/pptm; `vba_modules`, `remote_template`, `external_rels=[(source_part, "oleObject"\|uri, target)]`, `dde="DDEAUTO ..."` (split across two runs), `embeddings={"oleObject1.bin": bytes}`, `hidden_sheets`, `macrosheet`, `auto_open_name`, `core_props`, `xxe_part` (DOCTYPE + external entity, ST-18), `ppt_action`, `extra_parts` | OFF-* |
| `lnk` | `make_lnk(**kw)` | `target` (LinkInfo LocalBasePath), `idlist_path`, `args`, `working_dir`, `relative_path`, `icon`, `icon_index`, `show_cmd` (`SW_SHOWMINNOACTIVE`=7), `name`, `env_target`, `icon_env`, `net_name`, `tracker=(machine, mac6)`, `known_folder`, `unicode`, `append` | LNK-001..008 |
| `pdf` | `make_pdf(**kw)` | `open_action_js`, `javascript` (filtered stream), `js_filters`, `launch=(file, params)`, `uris`, `embedded_files=[(name, data)]`, `obfuscate_names` (`/J#61vaScript`), `extra_objects`, plus the `build` parameters: `version`, `header_prefix`, `extra_updates` (+%%EOF), `trailing`, `encrypt`, `prev_loop` | PDF-* |
| `pdf` | `PdfBuilder().add(dict, stream, filters)` / `.build(root)`, `make_objstm_pdf()`, `make_deep_array_pdf(depth)`, `make_filter_chain_pdf(layers)`, `encode_filters` | Flate/ASCIIHex/ASCII85 | PDF-009, ST-06/16 |
| `rtf` | `make_rtf(objects=[RtfObjectSpec(objclass, native, objupdate, objtype, hex_noise, size)], template=, header="{\\rt", fldinst=, deep_groups=, bin_data=, trailing=)`, `make_ole1(class, native)` | `URL_MONIKER_CLSID`, `EQUATION3_CLSID` | RTF-*, OFF-012/014 |
| `zip` | `make_zip([ZipEntrySpec(name, data, compress, encrypted, unix_mode, dos_attr, declared_size, comment)], comment=, prefix=, suffix=)` | The ZIP is written by hand: false flags, attributes and sizes are possible. `unix_mode=0o120777` symlink, `dos_attr=0x02` hidden | ARC-001..009/014 |
| `zip` | `make_zip_bomb(size)`, `make_overlapping_zip(n)`, `make_nested_zip(depth)`, `make_zip_many(n, identical=)` | The bomb is never produced in unpacked form | ARC-005, ST-01/03/08/10/15 |
| `zip` | `make_tar([TarMemberSpec(name, data, kind, linkname)])`, `make_tar_negative_size()`, `make_gzip(data, members=)`, `make_gzip_bomb(size)` | kind: file/dir/symlink/hardlink/chr/fifo | ST-04/13/22 |
| `iso` | `make_iso([IsoFileSpec(path, data, hidden)], volume_id=, application_id=, joliet=, joliet_only=, dir_loop=)` | One level of subdirectory (`"DIR/A.LNK"`) | ARC-003/006/011/012, ST-14 |
| `text` | `SCRIPTS[lang]`, `make_script(lang, body, bom=)`, `ps_encoded_command(text)` | ps1, vbs, js, bat, sh, py, php, hta, wsf, sct | SCR-* |
| `text` | `make_html_smuggling(payload)`, `make_clickfix_html()`, `make_phish_form()`, `make_svg_script()`, `make_hta()` | | HTM-* |
| `text` | `make_url_file(url, icon)`, `make_scf(icon)`, `make_library_ms(url)`, `make_msc()` | | WIN-* |
| `text` | `make_png(trailing)`, `make_strings_fixture()`, `deterministic_bytes(n, seed)` | | GEN-007/008/010, STR-* |

## Example: byte-level check test

```python
from malscope.analyzers.builtin import analyze_bytes          # type detection + a single analyzer
from malscope.core.modelkeys import PE
from tests.fixtures.builders import pe

data = pe.make_min_pe(sections=[pe.SectionSpec("UPX0", pe.RWX, b"\xc3")])
model = analyze_bytes(PE, data)       # stdlib PE backend
assert model.sections[0].is_writable
```

For extractor output use `from malscope.extractors.builtin import extract_all`: `extract_all(data, name=..., type_hint=..., passwords=...)` runs every applicable extractor for one level and returns a list of `ChildCandidate | LimitEvent`.

`build_fixtures.py` uses the same generators to write a named set under `tests/fixtures/generated/` (not committed to git): `python tests/fixtures/build_fixtures.py [--out DIR]`. Script files are written with a `.fixture` suffix.
