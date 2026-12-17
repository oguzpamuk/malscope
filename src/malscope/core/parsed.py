"""Parsed-model contracts produced by analyzers (WP-2) and consumed by checks (WP-3/4).

Checks never parse sample bytes themselves (FR-22). Each analyzer produces one
of the frozen dataclasses below exactly once per artifact; checks obtain it via
``ctx.model(PE)`` etc. (see :mod:`malscope.core.modelkeys`).

Contract rules:

* Models live only inside the worker; they may reference offsets into the
  artifact's :class:`~malscope.core.context.ByteView` but never copy large
  byte ranges (SEC-14).
* All names/strings are *raw* decoded text (``errors="backslashreplace"``,
  SEC-49); sanitisation happens at render time.
* Lists are bounded by ``Limits``; ``truncated`` flags signal a cut.
* Unit tests of checks construct these dataclasses directly, so checks can be
  developed and tested without optional libraries (pefile, olefile ...).

Field additions are backward compatible; renames/removals need a WP-1 RFC.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from malscope.core.filetypes import FileType

__all__ = [
    "ArchiveEntry",
    "ArchiveListing",
    "DotnetModel",
    "ElfModel",
    "ElfSegment",
    "HtmlModel",
    "LnkModel",
    "OfficeSheet",
    "OleModel",
    "OleNativeObject",
    "OleStream",
    "OoxmlModel",
    "OoxmlRelationship",
    "PdfModel",
    "PdfObject",
    "PeExport",
    "PeImport",
    "PeModel",
    "PeResource",
    "PeSection",
    "RtfModel",
    "RtfObject",
    "ScriptModel",
    "TextString",
    "TextView",
    "VbaModule",
]

# --------------------------------------------------------------------------- #
# Text view (catalog 6.4) - available for every artifact type
# --------------------------------------------------------------------------- #


@dataclass(frozen=True, slots=True)
class TextString:
    """One extracted string with its origin."""

    value: str
    offset: int
    encoding: str  # ascii | utf16le | utf8 | decoded
    #: Container-relative origin, e.g. OOXML part name or PDF object id.
    origin: str | None = None


@dataclass(frozen=True, slots=True)
class TextView:
    r"""Shared text representation used by STR/SCR/HTM checks (catalog 6.4).

    Attributes:
        text: Full decoded text for text-like types, otherwise the strings
            joined with ``\n`` (at most 32 MB, catalog 6.4).
        strings: Extracted strings with offsets (binary types; may be empty
            for text types, where ``text`` is authoritative).
        encoding: Detected encoding of ``text``.
        truncated: True if any limit cut the view.
    """

    text: str
    strings: tuple[TextString, ...] = ()
    encoding: str = "ascii"
    truncated: bool = False


@dataclass(frozen=True, slots=True)
class ScriptModel:
    """Normalised script text (SCR pre-processing, catalog 8.12)."""

    language: FileType
    raw_text: str
    #: Backticks/carets removed, concatenations folded, char-codes resolved.
    normalized_text: str
    line_count: int
    language_confidence: str  # high | medium | low


# --------------------------------------------------------------------------- #
# PE / .NET / ELF
# --------------------------------------------------------------------------- #


@dataclass(frozen=True, slots=True)
class PeSection:
    """A PE section header plus derived metrics."""

    name: str
    virtual_address: int
    virtual_size: int
    raw_offset: int
    raw_size: int
    characteristics: int
    entropy: float

    @property
    def is_executable(self) -> bool:
        """``IMAGE_SCN_MEM_EXECUTE``."""
        return bool(self.characteristics & 0x20000000)

    @property
    def is_writable(self) -> bool:
        """``IMAGE_SCN_MEM_WRITE``."""
        return bool(self.characteristics & 0x80000000)

    @property
    def is_readable(self) -> bool:
        """``IMAGE_SCN_MEM_READ``."""
        return bool(self.characteristics & 0x40000000)


@dataclass(frozen=True, slots=True)
class PeImport:
    """One imported symbol. ``name_norm`` is lower-case without A/W/Ex/ExA/ExW suffix."""

    dll: str
    name: str | None
    name_norm: str | None
    ordinal: int | None
    delay_load: bool = False


@dataclass(frozen=True, slots=True)
class PeExport:
    """One exported symbol."""

    name: str | None
    ordinal: int
    forwarder: str | None = None
    #: Export RVA (``None`` if unknown or forwarded); PE-019 fake export tables (WP-3).
    rva: int | None = None


@dataclass(frozen=True, slots=True)
class PeResource:
    """One leaf resource; content is addressed by offset into the artifact."""

    type_name: str
    name: str
    language: int
    offset: int
    size: int
    entropy: float


@dataclass(frozen=True, slots=True)
class PeModel:
    """Normalised PE view (analyzer ``pe``; pefile-backed, stdlib fallback for headers)."""

    machine: int
    is_64bit: bool
    is_dll: bool
    is_driver: bool
    subsystem: int
    timestamp: int
    entry_point_rva: int
    image_base: int
    dll_characteristics: int
    checksum: int
    computed_checksum: int | None
    sections: tuple[PeSection, ...]
    imports: tuple[PeImport, ...]
    exports: tuple[PeExport, ...]
    resources: tuple[PeResource, ...]
    overlay_offset: int | None
    overlay_size: int
    has_tls_callbacks: bool
    tls_callbacks: tuple[int, ...] = ()
    security_dir_offset: int | None = None
    security_dir_size: int = 0
    version_info: dict[str, str] = field(default_factory=dict)
    manifest: str | None = None
    rich_header: tuple[tuple[int, int, int], ...] | None = None
    pdb_path: str | None = None
    imphash: str | None = None
    is_dotnet: bool = False
    warnings: tuple[str, ...] = ()
    #: Opaque library handle (e.g. ``pefile.PE``) for rare advanced checks.
    #: Checks MUST degrade gracefully when it is ``None``.
    native: Any = None
    # --- WP-3 additions (optional, backward compatible; RFC-LOG) -------------
    #: ``OptionalHeader.MajorLinkerVersion`` (PE-030); ``None`` if unknown.
    linker_major: int | None = None
    #: ``IMAGE_DEBUG_DIRECTORY.Type`` values in order (16 = REPRO; PE-022).
    debug_entry_types: tuple[int, ...] = ()
    #: Directory ``TimeDateStamp`` values, keys ``export``/``debug``/``resource`` (PE-022).
    directory_timestamps: dict[str, int] = field(default_factory=dict)
    #: First ``WIN_CERTIFICATE.dwLength`` of the security directory (PE-027).
    certificate_length: int | None = None
    #: Raw signer/issuer ``commonName`` values found in the PKCS#7 blob, unverified (PE-040).
    signer_common_names: tuple[str, ...] = ()

    @property
    def import_names(self) -> frozenset[str]:
        """Set of normalised imported names."""
        return frozenset(i.name_norm for i in self.imports if i.name_norm)

    @property
    def is_signed(self) -> bool:
        """True if a security (Authenticode) directory is present (not verified)."""
        return self.security_dir_offset is not None and self.security_dir_size > 0


@dataclass(frozen=True, slots=True)
class DotnetModel:
    """.NET metadata view (analyzer ``dotnet``; requires dnfile)."""

    runtime_version: str | None
    type_refs: tuple[str, ...]
    member_refs: tuple[str, ...]
    user_strings: tuple[str, ...]
    resources: tuple[tuple[str, int, int], ...]  # (name, offset, size)
    pinvoke: tuple[tuple[str, str], ...]  # (dll, function)
    assembly_name: str | None = None
    is_native_aot: bool = False
    # --- WP-3 additions (optional, backward compatible; RFC-LOG) -------------
    #: ``TypeDef`` names as ``Namespace.Name`` (NET-001, NET-005).
    type_defs: tuple[str, ...] = ()
    #: ``MethodDef`` names (NET-001 name heuristic).
    method_defs: tuple[str, ...] = ()
    #: Custom attribute type names, e.g. ``ConfusedByAttribute`` (NET-001).
    custom_attributes: tuple[str, ...] = ()
    # --- WP-2 additions (optional, backward compatible; RFC-LOG) -------------
    #: ``GuidAttribute`` value on the assembly (TypeLib GUID), if present.
    typelib_guid: str | None = None
    #: Metadata stream names in header order (``#~``, ``#Strings``, ``#US`` ...).
    stream_names: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class ElfSegment:
    """ELF program header."""

    p_type: int
    flags: int
    offset: int
    filesz: int
    memsz: int


@dataclass(frozen=True, slots=True)
class ElfModel:
    """ELF view (analyzer ``elf``; stdlib headers, pyelftools for dynamic info)."""

    is_64bit: bool
    machine: int
    e_type: int
    segments: tuple[ElfSegment, ...]
    section_names: tuple[str, ...]
    section_count: int
    interpreter: str | None
    needed: tuple[str, ...]
    rpath: tuple[str, ...]
    dynsym: tuple[str, ...]
    has_exec_stack: bool
    # --- WP-3 additions (optional, backward compatible; RFC-LOG) -------------
    #: Raw ``e_shoff`` / ``e_shentsize`` / ``e_shstrndx`` header values (ELF-002).
    shoff: int | None = None
    shentsize: int | None = None
    shstrndx: int | None = None
    #: Raw ``e_phoff`` / ``e_phentsize`` header values (ELF-003 UPX ``l_info``).
    phoff: int | None = None
    phentsize: int | None = None
    #: Defined (exported) and undefined (imported) ``.dynsym`` names (ELF-004/007).
    dynsym_exports: tuple[str, ...] = ()
    dynsym_imports: tuple[str, ...] = ()
    # --- WP-2 additions (optional, backward compatible; RFC-LOG) -------------
    #: ``.modinfo`` key/value pairs of kernel modules (license, author, vermagic) (ELF-008).
    modinfo: dict[str, str] = field(default_factory=dict)


# --------------------------------------------------------------------------- #
# Office / RTF
# --------------------------------------------------------------------------- #


@dataclass(frozen=True, slots=True)
class OleStream:
    """One OLE2 stream (directory entry); content addressed by the analyzer."""

    path: str
    size: int
    clsid: str | None = None


@dataclass(frozen=True, slots=True)
class VbaModule:
    """One decompressed VBA module (also emitted as a ``vba_source`` child)."""

    name: str
    stream_path: str
    code: str


@dataclass(frozen=True, slots=True)
class OleModel:
    """OLE2 compound file view (analyzer ``ole``; olefile, oletools for VBA)."""

    streams: tuple[OleStream, ...]
    root_clsid: str | None
    has_vba: bool
    vba_modules: tuple[VbaModule, ...]
    is_encrypted: bool
    defects: tuple[str, ...] = ()
    metadata: dict[str, str] = field(default_factory=dict)
    # --- WP-4 additions (RFC-LOG 2026-10-30), all optional ------------------
    #: BIFF8 ``BOUNDSHEET`` records (OFF-008, OFF-017).
    sheets: tuple[OfficeSheet, ...] = ()
    #: Defined names; built-in names as ``_xlnm.<Name>`` (``_xlnm.Auto_Open``).
    defined_names: tuple[str, ...] = ()
    #: Decompiled XLM macro-sheet formulas, e.g. ``=EXEC("x")`` (OFF-008).
    macro_formulas: tuple[str, ...] = ()
    #: ``\x01Ole10Native`` package objects (OFF-013).
    native_objects: tuple[OleNativeObject, ...] = ()
    #: Word field instructions joined across runs (OFF-012), e.g. ``DDEAUTO c:\\x``.
    field_codes: tuple[str, ...] = ()
    #: DDE links / DDE-style cell formulas such as ``=cmd|' /c x'!A1`` (OFF-012).
    dde_links: tuple[str, ...] = ()
    #: ``(moniker_clsid, url)`` pairs found in link objects (RTF-003, office side).
    moniker_urls: tuple[tuple[str, str], ...] = ()
    #: Password that decrypted the document (``VelvetSweatshop`` ...), if any (OFF-016).
    decrypted_with: str | None = None
    # --- WP-2 additions (optional, backward compatible; RFC-LOG) -------------
    #: Storage entries (``size`` 0) with their CLSIDs, e.g. ``ObjectPool/_123`` (OFF-014/015).
    storages: tuple[OleStream, ...] = ()
    #: ProgIDs / class names from ``\x01CompObj`` streams (``Equation.3``, ``Package``) (OFF-014).
    prog_ids: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class OfficeSheet:
    """One workbook sheet (BIFF ``BOUNDSHEET`` or ``workbook.xml`` ``<sheet>``).

    Attributes:
        name: Sheet name.
        kind: ``worksheet`` | ``macrosheet`` | ``dialogsheet`` | ``chartsheet`` | ``vbmodule``.
        state: ``visible`` | ``hidden`` | ``veryHidden``.
        part: OOXML part name of the sheet (``None`` for BIFF).
    """

    name: str
    kind: str
    state: str
    part: str | None = None


@dataclass(frozen=True, slots=True)
class OleNativeObject:
    """One ``Ole10Native`` (OLE Package) object; content is emitted as a child."""

    stream_path: str
    filename: str | None
    source_path: str | None
    temp_path: str | None
    size: int


@dataclass(frozen=True, slots=True)
class OoxmlRelationship:
    """One ``*.rels`` relationship."""

    source_part: str
    rel_id: str
    rel_type: str
    target: str
    external: bool


@dataclass(frozen=True, slots=True)
class OoxmlModel:
    """OOXML package view (analyzer ``ooxml``; zipfile + defusedxml)."""

    subtype: str  # docx/docm/xlsx/xlsm/pptx/...
    parts: tuple[str, ...]
    content_types: dict[str, str]
    relationships: tuple[OoxmlRelationship, ...]
    has_vba_project: bool
    vba_modules: tuple[VbaModule, ...] = ()
    xml_with_dtd: tuple[str, ...] = ()
    hidden_sheets: tuple[str, ...] = ()
    metadata: dict[str, str] = field(default_factory=dict)
    # --- WP-4 additions (RFC-LOG 2026-10-30), all optional ------------------
    #: ``workbook.xml`` sheets with kind and state (OFF-008, OFF-017).
    sheets: tuple[OfficeSheet, ...] = ()
    #: ``<definedName name=...>`` values (``_xlnm.Auto_Open``) (OFF-008).
    defined_names: tuple[str, ...] = ()
    #: ``<f>`` formulas of ``xl/macrosheets/*`` parts (OFF-008).
    macro_formulas: tuple[str, ...] = ()
    #: Field instructions (``w:instrText`` joined per field, ``w:fldSimple@w:instr``) (OFF-012).
    field_codes: tuple[str, ...] = ()
    #: ``ddeService``/``ddeTopic`` of ``xl/externalLinks`` and DDE-style formulas (OFF-012).
    dde_links: tuple[str, ...] = ()
    #: ``ax:classid`` values of ``activeX/activeX*.xml`` parts (OFF-015).
    activex_clsids: tuple[str, ...] = ()
    #: ``ProgID`` values of embedded OLE objects (``o:OLEObject``) (OFF-014).
    ole_progids: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class RtfObject:
    r"""One ``\object`` group."""

    offset: int
    objclass: str | None
    objupdate: bool
    data_offset: int | None
    data_size: int
    clsid: str | None = None
    # --- WP-4 additions (RFC-LOG 2026-10-30), all optional ------------------
    #: OLE1 ``ClassName`` decoded from ``\objdata`` (may differ from ``\objclass``).
    class_name: str | None = None
    #: Moniker CLSIDs found in the decoded object data (RTF-003).
    moniker_clsids: tuple[str, ...] = ()
    #: URLs found in the decoded object data (UTF-16LE/ASCII) (RTF-003).
    urls: tuple[str, ...] = ()
    #: ``\objautlink`` present (RTF-003).
    autolink: bool = False
    #: Control words / whitespace interleaved in the ``\objdata`` hex (RTF-004 c).
    hex_noise: int = 0
    #: File name of an OLE Package payload, if any (OFF-013).
    native_filename: str | None = None


@dataclass(frozen=True, slots=True)
class RtfModel:
    """RTF view (analyzer ``rtf``; stdlib tokenizer)."""

    objects: tuple[RtfObject, ...]
    template: str | None
    header_variant: str
    max_group_depth: int
    control_words_unusual: tuple[str, ...] = ()
    # --- WP-4 additions (RFC-LOG 2026-10-30), all optional ------------------
    #: ``\fldinst`` texts (OFF-012).
    field_instructions: tuple[str, ...] = ()
    #: Number of ``\binN`` raw binary runs (RTF-004 d).
    bin_count: int = 0
    #: Total and unknown (not in the RTF dictionary) control words (RTF-004 e).
    control_word_total: int = 0
    unknown_control_words: int = 0
    #: Magics (``MZ``, ``%PDF``) found in hex data of ``\*`` ignorable groups (RTF-004 f).
    ignorable_magics: tuple[str, ...] = ()


# --------------------------------------------------------------------------- #
# PDF / LNK / archives / HTML
# --------------------------------------------------------------------------- #


@dataclass(frozen=True, slots=True)
class PdfObject:
    """One indirect object (bounded tokenizer, SEC-46)."""

    obj_id: int
    generation: int
    offset: int
    names: tuple[str, ...]  # normalised (``/J#61vaScript`` -> ``/JavaScript``)
    raw_names: tuple[str, ...]
    filters: tuple[str, ...]
    stream_offset: int | None
    stream_length: int
    dictionary_text: str
    #: WP-4 (RFC-LOG 2026-10-30): object was found inside an ``/ObjStm`` (PDF-009).
    in_object_stream: bool = False


@dataclass(frozen=True, slots=True)
class PdfModel:
    """PDF view (analyzer ``pdf``; own bounded tokenizer)."""

    version: str | None
    header_offset: int
    eof_count: int
    objects: tuple[PdfObject, ...]
    keyword_counts: dict[str, int]
    encrypted: bool
    open_action_types: tuple[str, ...]
    javascript_sources: tuple[tuple[int, str], ...]  # (obj_id, js text)
    uris: tuple[str, ...]
    embedded_files: tuple[tuple[str, int], ...]  # (declared name, obj_id)
    # --- WP-4 additions (RFC-LOG 2026-10-30), all optional ------------------
    #: Bytes after the last ``%%EOF`` marker (PDF-008 c).
    bytes_after_last_eof: int = 0
    #: True if an encrypted PDF was decrypted with the empty user password (PDF-012).
    decrypted: bool = False
    # --- WP-2 additions (optional, backward compatible; RFC-LOG) -------------
    #: Structural anomalies: ``xref_prev_loop``, ``filter_chain_too_long:<obj>`` (ST-06/14).
    defects: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class LnkModel:
    """Windows shortcut view (analyzer ``lnk``; LnkParse3 or stdlib minimal parser)."""

    target_path: str | None
    arguments: str | None
    working_dir: str | None
    icon_location: str | None
    icon_index: int
    show_command: int
    name_string: str | None
    relative_path: str | None
    env_target: str | None
    net_name: str | None
    machine_id: str | None
    droid_mac: str | None
    structure_size: int
    parser: str  # LnkParse3 | stdlib
    # --- WP-4 additions (RFC-LOG 2026-10-30), all optional ------------------
    #: LinkInfo volume serial (hex) and drive type (LNK-008).
    volume_serial: str | None = None
    drive_type: int | None = None
    #: ``(name, ISO-8601)`` header times: creation, access, write (LNK-008).
    file_times: tuple[tuple[str, str], ...] = ()
    #: IconEnvironmentDataBlock target (LNK-004).
    icon_env_location: str | None = None
    # --- WP-2 additions (optional, backward compatible; RFC-LOG) -------------
    #: Raw ``LinkFlags`` of the header.
    link_flags: int = 0
    #: Path decoded from the LinkTargetIDList shell items (best effort).
    idlist_path: str | None = None
    #: ExtraData block signatures in order (``-1`` = terminal block missing).
    extra_block_signatures: tuple[int, ...] = ()


@dataclass(frozen=True, slots=True)
class ArchiveEntry:
    """One entry of a container listing (listing precedes extraction)."""

    name_display: str
    name_raw_b64: str
    is_dir: bool
    is_symlink: bool
    is_hardlink: bool
    is_special: bool
    link_target: str | None
    compressed_size: int
    declared_size: int
    encrypted: bool
    hidden: bool
    header_offset: int | None = None
    comment: str | None = None


@dataclass(frozen=True, slots=True)
class ArchiveListing:
    """Container listing (analyzer ``archive``; zip/tar/gzip/iso stdlib, 7z/rar optional)."""

    format: FileType
    entries: tuple[ArchiveEntry, ...]
    entries_total: int
    encrypted_header: bool
    comment: str | None
    anomalies: tuple[str, ...]  # lfh_cd_mismatch, overlapping_entries, prepended_data ...
    truncated: bool = False
    # --- WP-4 additions (RFC-LOG 2026-10-30), all optional ------------------
    #: Disk image volume descriptor fields: ``volume_label``, ``system_id``,
    #: ``application_id``, ``creation_date`` (ARC-011).
    volume_info: dict[str, str] = field(default_factory=dict)
    #: Names of entries only visible through the anomaly (LFH-only, second archive) (ARC-009).
    anomaly_entries: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class HtmlModel:
    """HTML/SVG view (analyzer ``html``; stdlib html.parser, never rendered)."""

    title: str | None
    scripts: tuple[tuple[int, str], ...]  # (offset, inline script text)
    forms: tuple[tuple[str | None, bool], ...]  # (action, has_password_input)
    meta_refresh: tuple[str, ...]
    links: tuple[str, ...]
    event_handlers: tuple[str, ...]
    large_literals: tuple[tuple[int, int], ...]  # (offset, length) of >= 10 KB literals
    # --- WP-2 additions (optional, backward compatible; RFC-LOG) -------------
    #: ``<iframe>`` ``(src, hidden)`` (zero size or ``display:none``) (HTM-006).
    iframes: tuple[tuple[str, bool], ...] = ()
    #: ``<script src=...>`` values (SCR-020, HTM).
    script_sources: tuple[str, ...] = ()
    #: ``<a download>`` ``(href, download_name)`` (HTM-001/009).
    downloads: tuple[tuple[str, str], ...] = ()
    #: Attributes of ``<hta:application>`` (SCR-019).
    hta_attributes: dict[str, str] = field(default_factory=dict)
    #: First element name (``html``, ``svg`` ...).
    root_tag: str | None = None
    #: Navigation/download targets ``(tag, url, has_download_attr)``: ``<a|area href>``,
    #: ``<form action>``, ``<iframe|embed|object src|data>`` - not ``<script src>``,
    #: ``<link href>`` or ``<img src>`` (HTM-009, ANL-08).
    nav_links: tuple[tuple[str, str, bool], ...] = ()
