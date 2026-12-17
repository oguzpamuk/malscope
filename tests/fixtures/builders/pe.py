"""Minimal, harmless PE / .NET image builder (stdlib only, CAT 11.2).

Every image produced here is a *structure* fixture: code sections contain a
single ``ret`` (``C3``) unless the caller passes other bytes, import tables only
contain names, and nothing is ever loaded or executed.

Public API::

    make_min_pe(...)          -> bytes   # PE32 / PE32+ with optional directories
    make_min_dotnet(...)      -> bytes   # PE32 + CLR header + ECMA-335 metadata
    make_fake_certificate(...) -> bytes  # DER-ish blob with CN attributes (not a real PKCS#7)
    SectionSpec, ExportSpec, ResourceSpec

Layout: file alignment 0x200, section alignment 0x1000, user sections first,
then an auto ``.rdata`` (imports/exports/TLS/debug/CLR) and ``.rsrc``.
"""

from __future__ import annotations

import struct
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field

FILE_ALIGN = 0x200
SECT_ALIGN = 0x1000
RX = 0x60000020  # CODE | EXECUTE | READ
RW = 0xC0000040  # INITIALIZED_DATA | READ | WRITE
RO = 0x40000040  # INITIALIZED_DATA | READ
RWX = 0xE0000020
DOS_STUB_TEXT = b"This program cannot be run in DOS mode.\r\r\n$"
RT = {"RT_ICON": 3, "RT_RCDATA": 10, "RT_GROUP_ICON": 14, "RT_VERSION": 16, "RT_MANIFEST": 24}


def _align(value: int, alignment: int) -> int:
    return (value + alignment - 1) // alignment * alignment


@dataclass(frozen=True)
class SectionSpec:
    """A user section. ``raw_size``/``virtual_size`` may lie on purpose."""

    name: str
    characteristics: int = RX
    data: bytes = b"\xc3"
    virtual_size: int | None = None
    raw_size: int | None = None


@dataclass(frozen=True)
class ExportSpec:
    """An export; ``forwarder`` (``"NTDLL.RtlFoo"``) replaces the code RVA."""

    name: str | None
    rva: int = 0x1000
    forwarder: str | None = None


@dataclass(frozen=True)
class ResourceSpec:
    """A leaf resource. ``type_``/``name`` are ids (int) or names (str)."""

    type_: int | str
    name: int | str
    data: bytes
    lang: int = 1033


@dataclass
class _Blob:
    """Growing byte buffer whose offsets map to RVAs (``base`` = section RVA)."""

    base: int
    buf: bytearray = field(default_factory=bytearray)

    def put(self, data: bytes, align: int = 4) -> int:
        while len(self.buf) % align:
            self.buf.append(0)
        rva = self.base + len(self.buf)
        self.buf += data
        return rva

    def reserve(self, size: int, align: int = 4) -> int:
        return self.put(b"\x00" * size, align)

    def patch(self, rva: int, data: bytes) -> None:
        off = rva - self.base
        self.buf[off : off + len(data)] = data


# --------------------------------------------------------------------------- #
# Directory builders
# --------------------------------------------------------------------------- #


def _thunks(blob: _Blob, funcs: Sequence[str | int], is_64: bool) -> bytes:
    fmt, flag = ("<Q", 1 << 63) if is_64 else ("<I", 1 << 31)
    out = b""
    for fn in funcs:
        if isinstance(fn, int):
            out += struct.pack(fmt, flag | fn)
        else:
            hint = blob.put(struct.pack("<H", 0) + fn.encode() + b"\x00", 2)
            out += struct.pack(fmt, hint)
    return out + struct.pack(fmt, 0)


def _build_imports(
    blob: _Blob, imports: Mapping[str, Sequence[str | int]], is_64: bool
) -> tuple[int, int]:
    desc_rva = blob.reserve(20 * (len(imports) + 1))
    for i, (dll, funcs) in enumerate(imports.items()):
        name_rva = blob.put(dll.encode() + b"\x00", 2)
        ilt = blob.put(_thunks(blob, funcs, is_64), 8)
        iat = blob.put(_thunks(blob, funcs, is_64), 8)
        blob.patch(desc_rva + 20 * i, struct.pack("<IIIII", ilt, 0, 0, name_rva, iat))
    return desc_rva, 20 * (len(imports) + 1)


def _build_delay(
    blob: _Blob, imports: Mapping[str, Sequence[str | int]], is_64: bool
) -> tuple[int, int]:
    desc_rva = blob.reserve(32 * (len(imports) + 1))
    for i, (dll, funcs) in enumerate(imports.items()):
        name_rva = blob.put(dll.encode() + b"\x00", 2)
        handle = blob.reserve(8, 8)
        int_rva = blob.put(_thunks(blob, funcs, is_64), 8)
        iat = blob.put(_thunks(blob, funcs, is_64), 8)
        blob.patch(
            desc_rva + 32 * i, struct.pack("<8I", 1, name_rva, handle, iat, int_rva, 0, 0, 0)
        )
    return desc_rva, 32 * (len(imports) + 1)


def _build_exports(blob: _Blob, exports: Sequence[ExportSpec], dll_name: str) -> tuple[int, int]:
    start = blob.reserve(40)
    name_rva = blob.put(dll_name.encode() + b"\x00", 1)
    funcs: list[int] = []
    for exp in exports:
        funcs.append(blob.put(exp.forwarder.encode() + b"\x00", 1) if exp.forwarder else exp.rva)
    named = sorted((e.name, i) for i, e in enumerate(exports) if e.name)
    name_rvas = [blob.put(n.encode() + b"\x00", 1) for n, _ in named]
    aof = blob.put(struct.pack(f"<{len(funcs)}I", *funcs))
    aon = blob.put(struct.pack(f"<{len(name_rvas)}I", *name_rvas))
    aoo = blob.put(struct.pack(f"<{len(named)}H", *[i for _, i in named]), 2)
    hdr = struct.pack(
        "<IIHHIIIIIII", 0, 0, 0, 0, name_rva, 1, len(funcs), len(named), aof, aon, aoo
    )
    blob.patch(start, hdr)
    return start, blob.base + len(blob.buf) - start


def _build_tls(
    blob: _Blob, callbacks: Sequence[int], image_base: int, is_64: bool
) -> tuple[int, int]:
    fmt = "<Q" if is_64 else "<I"
    index = blob.reserve(4)
    raw = blob.reserve(16)
    table = b"".join(struct.pack(fmt, image_base + c) for c in callbacks) + struct.pack(fmt, 0)
    cb_rva_va = image_base + blob.put(table, 8)
    vals = (image_base + raw, image_base + raw + 16, image_base + index, cb_rva_va)
    tls = struct.pack("<QQQQII" if is_64 else "<IIIIII", *vals, 0, 0)
    rva = blob.put(tls, 8)
    return rva, len(tls)


def _build_debug(
    blob: _Blob, pdb_path: str | None, repro: bool, timestamp: int
) -> tuple[int, int, list[tuple[int, int]]]:
    """Return (rva, size, [(entry_rva, data_rva)]) - PointerToRawData is patched later."""
    entries: list[tuple[int, bytes]] = []
    if pdb_path is not None:
        cv = b"RSDS" + bytes(range(16)) + struct.pack("<I", 1) + pdb_path.encode() + b"\x00"
        entries.append((2, cv))
    if repro:
        entries.append((16, b""))
    dir_rva = blob.reserve(28 * len(entries))
    fixups = []
    for i, (typ, data) in enumerate(entries):
        data_rva = blob.put(data) if data else 0
        blob.patch(
            dir_rva + 28 * i,
            struct.pack("<IIHHIIII", 0, timestamp, 0, 0, typ, len(data), data_rva, 0),
        )
        fixups.append((dir_rva + 28 * i, data_rva))
    return dir_rva, 28 * len(entries), fixups


# --------------------------------------------------------------------------- #
# Resources and VersionInfo
# --------------------------------------------------------------------------- #


def _vs_node(
    key: str, value: bytes, wtype: int, children: Sequence[bytes], value_words: int | None = None
) -> bytes:
    body = struct.pack("<HHH", 0, 0, wtype) + key.encode("utf-16-le") + b"\x00\x00"
    body += b"\x00" * (-len(body) % 4)
    body += value
    for child in children:
        body += b"\x00" * (-len(body) % 4)
        body += child
    vlen = value_words if value_words is not None else len(value)
    return struct.pack("<HH", len(body), vlen) + body[4:]


def make_version_info(strings: Mapping[str, str], lang_cp: str = "040904B0") -> bytes:
    """Build a ``VS_VERSIONINFO`` blob (RT_VERSION resource)."""
    fixed = struct.pack(
        "<13I", 0xFEEF04BD, 0x00010000, 0x00010000, 0, 0x00010000, 0, 0x3F, 0, 0x40004, 1, 0, 0, 0
    )
    entries = []
    for k, v in strings.items():
        val = v.encode("utf-16-le") + b"\x00\x00"
        entries.append(_vs_node(k, val, 1, (), len(v) + 1))
    table = _vs_node(lang_cp, b"", 1, entries)
    sfi = _vs_node("StringFileInfo", b"", 1, [table])
    var = _vs_node("Translation", struct.pack("<HH", 0x0409, 0x04B0), 0, ())
    vfi = _vs_node("VarFileInfo", b"", 1, [var])
    return _vs_node("VS_VERSION_INFO", fixed, 0, [sfi, vfi])


def _res_key(value: int | str) -> tuple[int, int | str]:
    return (0, value) if isinstance(value, str) else (1, value)


def _build_resources(base: int, resources: Sequence[ResourceSpec]) -> bytes:  # noqa: C901
    """Three-level resource tree (type/name/lang); returns the section bytes."""
    tree: dict[int | str, dict[int | str, dict[int, bytes]]] = {}
    for r in resources:
        tree.setdefault(r.type_, {}).setdefault(r.name, {})[r.lang] = r.data
    dirs = bytearray()
    strings = bytearray()
    datas: list[tuple[int, bytes]] = []  # (data-entry offset in dirs, data)
    name_fix: list[tuple[int, str]] = []  # (entry offset, name)

    def directory(children: Sequence[int | str]) -> tuple[int, list[int]]:
        named = sorted(c for c in children if isinstance(c, str))
        ids = sorted(c for c in children if isinstance(c, int))
        off = len(dirs)
        dirs.extend(struct.pack("<IIHHHH", 0, 0, 0, 0, len(named), len(ids)))
        slots = []
        for child in [*named, *ids]:
            slots.append(len(dirs))
            if isinstance(child, str):
                name_fix.append((len(dirs), child))
                dirs.extend(struct.pack("<II", 0, 0))
            else:
                dirs.extend(struct.pack("<II", child, 0))
        return off, slots

    def ordered(keys: Sequence[int | str]) -> list[int | str]:
        return sorted(keys, key=_res_key)

    _, type_slots = directory(list(tree))
    for t_slot, t_key in zip(type_slots, ordered(list(tree)), strict=True):
        names = tree[t_key]
        n_off, n_slots = directory(list(names))
        struct.pack_into("<I", dirs, t_slot + 4, 0x80000000 | n_off)
        for n_slot, n_key in zip(n_slots, ordered(list(names)), strict=True):
            langs = names[n_key]
            l_off, l_slots = directory(list(langs))
            struct.pack_into("<I", dirs, n_slot + 4, 0x80000000 | l_off)
            for l_slot, lang in zip(l_slots, sorted(langs), strict=True):
                entry_off = len(dirs)
                dirs.extend(b"\x00" * 16)
                struct.pack_into("<I", dirs, l_slot + 4, entry_off)
                datas.append((entry_off, langs[lang]))
    for entry_off, name in name_fix:
        s_off = len(dirs) + len(strings)
        strings.extend(struct.pack("<H", len(name)) + name.encode("utf-16-le"))
        struct.pack_into("<I", dirs, entry_off, 0x80000000 | s_off)
    out = dirs + strings
    for entry_off, data in datas:
        out.extend(b"\x00" * (-len(out) % 8))
        struct.pack_into("<IIII", out, entry_off, base + len(out), len(data), 0, 0)
        out.extend(data)
    return bytes(out)


# --------------------------------------------------------------------------- #
# Headers
# --------------------------------------------------------------------------- #


def _rol(value: int, shift: int) -> int:
    shift &= 31
    return ((value << shift) | (value >> (32 - shift))) & 0xFFFFFFFF


def _dos_and_rich(rich: Sequence[tuple[int, int, int]] | None, bad_checksum: bool) -> bytes:
    dos = bytearray(b"MZ" + b"\x90\x00" + b"\x00" * 56 + b"\x00\x00\x00\x00")
    stub = b"\x0e\x1f\xba\x0e\x00\xb4\x09\xcd\x21\xb8\x01\x4c\xcd\x21" + DOS_STUB_TEXT
    dos += stub + b"\x00" * (0x80 - 64 - len(stub))
    if rich:
        key = 0x80
        for i in range(0x80):
            if 0x3C <= i < 0x40:
                continue
            key = (key + _rol(dos[i], i)) & 0xFFFFFFFF
        for prod, build, count in rich:
            key = (key + _rol((prod << 16) | build, count)) & 0xFFFFFFFF
        if bad_checksum:
            key ^= 0x1234
        body = struct.pack("<4I", 0x536E6144 ^ key, key, key, key)
        for prod, build, count in rich:
            body += struct.pack("<II", ((prod << 16) | build) ^ key, count ^ key)
        dos += body + b"Rich" + struct.pack("<I", key)
    dos += b"\x00" * (-len(dos) % 8)
    struct.pack_into("<I", dos, 0x3C, len(dos))
    return bytes(dos)


@dataclass
class _Layout:
    name: bytes
    vsize: int
    rva: int
    raw_off: int
    raw_size: int
    chars: int
    data: bytes


def _place(
    specs: Sequence[tuple[str, int, bytes, int | None, int | None]], headers_size: int
) -> list[_Layout]:
    rva, raw = SECT_ALIGN, _align(headers_size, FILE_ALIGN)
    out = []
    for name, chars, data, vsize, rsize in specs:
        real_raw = _align(len(data), FILE_ALIGN)
        vs = vsize if vsize is not None else max(len(data), 1)
        out.append(
            _Layout(
                name.encode()[:8].ljust(8, b"\x00"),
                vs,
                rva,
                raw if real_raw else 0,
                rsize if rsize is not None else real_raw,
                chars,
                data,
            )
        )
        rva += _align(max(vs, len(data), 1), SECT_ALIGN)
        raw += real_raw
    return out


def pe_checksum(data: bytes, checksum_offset: int) -> int:
    """Compute the PE optional-header checksum (same algorithm as the loader)."""
    total = 0
    padded = data + b"\x00" * (len(data) % 2)
    for i in range(0, len(padded), 2):
        if checksum_offset <= i < checksum_offset + 4:
            continue
        total += padded[i] | (padded[i + 1] << 8)
        total = (total & 0xFFFF) + (total >> 16)
    total = (total & 0xFFFF) + (total >> 16)
    return (total + len(data)) & 0xFFFFFFFF


@dataclass
class PeOptions:
    """All knobs of :func:`make_min_pe` (see its docstring)."""

    is_64bit: bool = False
    dll: bool = False
    subsystem: int = 3
    machine: int | None = None
    timestamp: int = 0x60000000
    sections: Sequence[SectionSpec] | None = None
    imports: Mapping[str, Sequence[str | int]] | None = None
    delay_imports: Mapping[str, Sequence[str | int]] | None = None
    exports: Sequence[ExportSpec] | None = None
    export_dll_name: str = "malscope_test.dll"
    tls_callbacks: Sequence[int] = ()
    resources: Sequence[ResourceSpec] = ()
    version_info: Mapping[str, str] | None = None
    manifest: str | None = None
    overlay: bytes = b""
    entry_point: int | None = None
    dll_characteristics: int = 0x8160
    checksum: int | str = 0
    rich_header: Sequence[tuple[int, int, int]] | None = None
    rich_bad_checksum: bool = False
    pdb_path: str | None = None
    repro: bool = False
    certificate: bytes | None = None
    after_certificate: bytes = b""
    linker_version: tuple[int, int] = (14, 0)
    declared_sections: int | None = None
    image_base: int | None = None
    clr_metadata: bytes | None = None
    clr_resources: bytes = b""


def make_min_pe(**kwargs: object) -> bytes:
    """Build a harmless PE image.

    Keyword arguments mirror :class:`PeOptions`:

    * ``is_64bit``, ``dll``, ``subsystem`` (1 native/driver, 2 GUI, 3 console),
      ``machine``, ``timestamp``, ``image_base``, ``dll_characteristics``.
    * ``sections``: list of :class:`SectionSpec` (default one ``.text`` RX ``C3``).
    * ``imports`` / ``delay_imports``: ``{"kernel32.dll": ["VirtualAlloc", 17]}``
      (int = ordinal).
    * ``exports``: list of :class:`ExportSpec`; ``export_dll_name``.
    * ``tls_callbacks``: callback RVAs; ``pdb_path``; ``repro`` (debug REPRO entry).
    * ``resources``: list of :class:`ResourceSpec`; ``version_info`` dict;
      ``manifest`` XML text.
    * ``overlay``: bytes after the last section; ``certificate``: bCertificate
      payload of a WIN_CERTIFICATE appended after the overlay;
      ``after_certificate``: bytes after the certificate (PE-027).
    * ``rich_header``: ``[(prod_id, build, count)]``; ``rich_bad_checksum``.
    * ``checksum``: int or ``"valid"`` to compute the correct value.
    * ``declared_sections``: lie in ``NumberOfSections`` (ST-12).
    """
    opt = PeOptions(**kwargs)  # type: ignore[arg-type]
    return _build_pe(opt)


def _rdata_needed(o: PeOptions) -> bool:
    return bool(
        o.imports
        or o.delay_imports
        or o.exports
        or o.tls_callbacks
        or o.pdb_path
        or o.repro
        or o.clr_metadata
    )


def _build_pe(o: PeOptions) -> bytes:  # noqa: C901 - linear assembly of one image
    is64 = o.is_64bit
    image_base = o.image_base if o.image_base is not None else (0x140000000 if is64 else 0x400000)
    user = list(o.sections) if o.sections is not None else [SectionSpec(".text")]
    resources = list(o.resources)
    if o.version_info is not None:
        resources.append(ResourceSpec(16, 1, make_version_info(o.version_info)))
    if o.manifest is not None:
        resources.append(ResourceSpec(24, 1, o.manifest.encode()))
    n_sections = len(user) + int(_rdata_needed(o)) + int(bool(resources))
    dos = _dos_and_rich(o.rich_header, o.rich_bad_checksum)
    opt_size = 240 if is64 else 224
    headers_size = len(dos) + 4 + 20 + opt_size + 40 * n_sections
    specs: list[tuple[str, int, bytes, int | None, int | None]] = [
        (s.name, s.characteristics, s.data, s.virtual_size, s.raw_size) for s in user
    ]
    pre = _place(specs, headers_size)
    next_rva = (
        _align(pre[-1].rva + max(pre[-1].vsize, len(pre[-1].data), 1), SECT_ALIGN)
        if pre
        else SECT_ALIGN
    )
    dirs = [(0, 0)] * 16
    debug_fix: list[tuple[int, int]] = []
    rdata: _Blob | None = None
    if _rdata_needed(o):
        rdata = _Blob(next_rva)
        if o.imports:
            dirs[1] = _build_imports(rdata, o.imports, is64)
        if o.delay_imports:
            dirs[13] = _build_delay(rdata, o.delay_imports, is64)
        if o.exports:
            dirs[0] = _build_exports(rdata, o.exports, o.export_dll_name)
        if o.tls_callbacks:
            dirs[9] = _build_tls(rdata, o.tls_callbacks, image_base, is64)
        if o.pdb_path or o.repro:
            d_rva, d_size, debug_fix = _build_debug(rdata, o.pdb_path, o.repro, o.timestamp)
            dirs[6] = (d_rva, d_size)
        if o.clr_metadata is not None:
            dirs[14] = _build_clr(rdata, o.clr_metadata, o.clr_resources)
        specs.append((".rdata", RO, bytes(rdata.buf), None, None))
        next_rva = _align(next_rva + len(rdata.buf), SECT_ALIGN)
    if resources:
        rsrc = _build_resources(next_rva, resources)
        dirs[2] = (next_rva, len(rsrc))
        specs.append((".rsrc", RO, rsrc, None, None))
    layout = _place(specs, headers_size)
    # Patch debug PointerToRawData now that file offsets are known.
    if rdata is not None and debug_fix:
        sec = next(s for s in layout if s.name.rstrip(b"\x00") == b".rdata")
        buf = bytearray(sec.data)
        for entry_rva, data_rva in debug_fix:
            ptr = sec.raw_off + (data_rva - sec.rva) if data_rva else 0
            struct.pack_into("<I", buf, entry_rva - sec.rva + 24, ptr)
        sec.data = bytes(buf)
    size_of_image = _align(
        layout[-1].rva + max(layout[-1].vsize, len(layout[-1].data), 1), SECT_ALIGN
    )
    ep = o.entry_point if o.entry_point is not None else (layout[0].rva if layout else 0)
    machine = o.machine if o.machine is not None else (0x8664 if is64 else 0x14C)
    chars = 0x0102 | (0x2000 if o.dll else 0) | (0x0020 if is64 else 0)
    coff = struct.pack(
        "<HHIIIHH",
        machine,
        o.declared_sections if o.declared_sections is not None else len(layout),
        o.timestamp,
        0,
        0,
        opt_size,
        chars,
    )
    size_code = sum(_align(len(s.data), FILE_ALIGN) for s in layout if s.chars & 0x20)
    std = struct.pack(
        "<HBBIIII",
        0x20B if is64 else 0x10B,
        o.linker_version[0],
        o.linker_version[1],
        size_code,
        0,
        0,
        ep,
    ) + struct.pack("<I", SECT_ALIGN)
    if not is64:
        std += struct.pack("<I", 0)  # BaseOfData
    base_fmt = "<Q" if is64 else "<I"
    win = struct.pack(base_fmt, image_base) + struct.pack(
        "<IIHHHHHHIIIIHH",
        SECT_ALIGN,
        FILE_ALIGN,
        6,
        0,
        0,
        0,
        6,
        0,
        0,
        size_of_image,
        _align(headers_size, FILE_ALIGN),
        0,
        o.subsystem,
        o.dll_characteristics,
    )
    stack_fmt = "<QQQQ" if is64 else "<IIII"
    win += struct.pack(stack_fmt, 0x100000, 0x1000, 0x100000, 0x1000) + struct.pack("<II", 0, 16)
    data_dirs = b"".join(struct.pack("<II", *d) for d in dirs)
    sect_table = b"".join(
        struct.pack(
            "<8sIIIIIIHHI", s.name, s.vsize, s.rva, s.raw_size, s.raw_off, 0, 0, 0, 0, s.chars
        )
        for s in layout
    )
    header = bytearray(dos + b"PE\x00\x00" + coff + std + win + data_dirs + sect_table)
    header += b"\x00" * (_align(len(header), FILE_ALIGN) - len(header))
    body = bytearray(header)
    for s in layout:
        if s.raw_off:
            body += b"\x00" * (s.raw_off - len(body))
            body += s.data + b"\x00" * (_align(len(s.data), FILE_ALIGN) - len(s.data))
    body += o.overlay
    if o.certificate is not None:
        cert = struct.pack("<IHH", 8 + len(o.certificate), 0x0200, 0x0002) + o.certificate
        cert += b"\x00" * (-len(cert) % 8)
        dd_off = len(dos) + 4 + 20 + (112 if is64 else 96) + 4 * 8
        struct.pack_into("<II", body, dd_off, len(body), len(cert))
        body += cert
    body += o.after_certificate
    cks_off = len(dos) + 4 + 20 + 64
    if o.checksum == "valid":
        struct.pack_into("<I", body, cks_off, pe_checksum(bytes(body), cks_off))
    else:
        struct.pack_into("<I", body, cks_off, int(o.checksum))
    return bytes(body)


def make_fake_certificate(common_names: Sequence[str] = ("Malscope Test Signer",)) -> bytes:
    """Return a DER-like blob containing ``commonName`` attributes (not a valid signature)."""
    inner = b""
    for cn in common_names:
        val = cn.encode()
        attr = b"\x06\x03\x55\x04\x03" + b"\x0c" + bytes([len(val)]) + val
        inner += b"\x30" + bytes([len(attr)]) + attr
    return b"\x30\x82" + struct.pack(">H", len(inner)) + inner


# --------------------------------------------------------------------------- #
# .NET
# --------------------------------------------------------------------------- #


def _build_clr(blob: _Blob, metadata: bytes, resources: bytes) -> tuple[int, int]:
    md_rva = blob.put(metadata, 4)
    res_rva = blob.put(resources, 8) if resources else 0
    hdr = struct.pack("<IHH", 72, 2, 5) + struct.pack("<II", md_rva, len(metadata))
    hdr += struct.pack("<II", 1, 0) + struct.pack("<II", res_rva, len(resources)) + b"\x00" * 40
    return blob.put(hdr, 4), 72


def _cint(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    if n < 0x4000:
        return struct.pack(">H", 0x8000 | n)
    return struct.pack(">I", 0xC0000000 | n)


class _Heaps:
    def __init__(self) -> None:
        self.strings = bytearray(b"\x00")
        self.blob = bytearray(b"\x00")
        self.us = bytearray(b"\x00")
        self.guid = bytearray()
        self._s: dict[str, int] = {"": 0}

    def s(self, text: str) -> int:
        if text not in self._s:
            self._s[text] = len(self.strings)
            self.strings += text.encode() + b"\x00"
        return self._s[text]

    def b(self, data: bytes) -> int:
        off = len(self.blob)
        self.blob += _cint(len(data)) + data
        return off

    def u(self, text: str) -> int:
        off = len(self.us)
        raw = text.encode("utf-16-le")
        self.us += _cint(len(raw) + 1) + raw + b"\x00"
        return off

    def g(self, raw: bytes) -> int:
        self.guid += raw
        return len(self.guid) // 16


def _guid_bytes(text: str) -> bytes:
    h = text.strip("{}").replace("-", "")
    b = bytes.fromhex(h)
    return b[3::-1] + b[5:3:-1] + b[7:5:-1] + b[8:]


@dataclass
class DotnetSpec:
    """Inputs of :func:`make_min_dotnet`."""

    assembly_name: str = "MalscopeTest"
    type_defs: Sequence[tuple[str, str]] = (("MalscopeTest", "Program"),)
    member_refs: Sequence[tuple[str, str, str]] = (("System", "Console", "WriteLine"),)
    user_strings: Sequence[str] = ("malscope-test",)
    resources: Sequence[tuple[str, bytes]] = ()
    pinvoke: Sequence[tuple[str, str]] = ()
    typelib_guid: str | None = None
    runtime_version: str = "v4.0.30319"


def make_dotnet_metadata(spec: DotnetSpec) -> tuple[bytes, bytes]:  # noqa: C901
    """Return ``(metadata_root, resources_blob)`` for :func:`make_min_dotnet`."""
    h = _Heaps()
    tables: dict[int, list[bytes]] = {}
    p = struct.pack
    tables[0x00] = [p("<HHHHH", 0, h.s(spec.assembly_name + ".dll"), h.g(bytes(range(16))), 0, 0)]
    type_refs: list[tuple[str, str]] = []

    def typeref(ns: str, name: str) -> int:
        if (ns, name) not in type_refs:
            type_refs.append((ns, name))
        return type_refs.index((ns, name)) + 1

    member_rows = []
    for ns, typ, member in spec.member_refs:
        sig = b"\x20\x01\x01\x1d\x05" if member == "Load" else b"\x20\x00\x01"
        member_rows.append((typeref(ns, typ), member, sig))
    ca_rows = []
    if spec.typelib_guid:
        ctor = len(member_rows) + 1
        member_rows.append(
            (
                typeref("System.Runtime.InteropServices", "GuidAttribute"),
                ".ctor",
                b"\x20\x01\x01\x0e",
            )
        )
        val = spec.typelib_guid.encode()
        ca_rows.append(
            p(
                "<HHH",
                (1 << 5) | 14,
                (ctor << 3) | 3,
                h.b(b"\x01\x00" + _cint(len(val)) + val + b"\x00\x00"),
            )
        )
    tables[0x01] = [p("<HHH", (1 << 2) | 0, h.s(name), h.s(ns)) for ns, name in type_refs]
    methods = [
        p("<IHHHHH", 0, 0, 0x2096, h.s(fn), h.b(b"\x00\x00\x01"), 1) for _, fn in spec.pinvoke
    ]
    tables[0x02] = [p("<IHHHHH", 0, h.s("<Module>"), 0, 0, 1, 1)] + [
        p("<IHHHHH", 0x100001, h.s(name), h.s(ns), 0, 1, len(methods) + 1)
        for ns, name in spec.type_defs
    ]
    if methods:
        tables[0x06] = methods
    tables[0x0A] = [
        p("<HHH", (cls << 3) | 1, h.s(name), h.b(sig)) for cls, name, sig in member_rows
    ]
    if ca_rows:
        tables[0x0C] = ca_rows
    dlls = sorted({d for d, _ in spec.pinvoke})
    if spec.pinvoke:
        tables[0x1A] = [p("<H", h.s(d)) for d in dlls]
        tables[0x1C] = [
            p("<HHHH", 0x0100, ((i + 1) << 1) | 1, h.s(fn), dlls.index(dll) + 1)
            for i, (dll, fn) in enumerate(spec.pinvoke)
        ]
    tables[0x20] = [p("<IHHHHIHHH", 0x8004, 1, 0, 0, 0, 0, 0, h.s(spec.assembly_name), 0)]
    res_blob = bytearray()
    res_rows = []
    for name, data in spec.resources:
        res_rows.append(p("<IIHH", len(res_blob), 1, h.s(name), 0))
        res_blob += p("<I", len(data)) + data
        res_blob += b"\x00" * (-len(res_blob) % 8)
    if res_rows:
        tables[0x28] = res_rows
    for text in spec.user_strings:
        h.u(text)
    valid = sum(1 << t for t in tables)
    tilde = p("<IBBBBQQ", 0, 2, 0, 0, 1, valid, 0x16003301FA00)
    tilde += b"".join(p("<I", len(tables[t])) for t in sorted(tables))
    tilde += b"".join(b"".join(tables[t]) for t in sorted(tables))
    streams = [
        ("#~", bytes(tilde)),
        ("#Strings", bytes(h.strings)),
        ("#US", bytes(h.us)),
        ("#GUID", bytes(h.guid)),
        ("#Blob", bytes(h.blob)),
    ]
    ver = spec.runtime_version.encode() + b"\x00"
    ver += b"\x00" * (-len(ver) % 4)
    head = p("<IHHII", 0x424A5342, 1, 1, 0, len(ver)) + ver + p("<HH", 0, len(streams))
    hdr_len = len(head) + sum(8 + _align(len(n) + 1, 4) for n, _ in streams)
    offset = hdr_len
    body = b""
    for name, data in streams:
        padded = data + b"\x00" * (-len(data) % 4)
        nm = name.encode() + b"\x00"
        head += p("<II", offset, len(padded)) + nm + b"\x00" * (-len(nm) % 4)
        body += padded
        offset += len(padded)
    return head + body, bytes(res_blob)


def make_min_dotnet(spec: DotnetSpec | None = None, **pe_kwargs: object) -> bytes:
    """Build a PE32 with a CLR header and minimal ECMA-335 metadata.

    Tables emitted: Module, TypeRef, TypeDef, MethodDef (P/Invoke stubs),
    MemberRef, CustomAttribute (``GuidAttribute`` when ``typelib_guid``),
    ModuleRef, ImplMap, Assembly, ManifestResource. Heaps: ``#Strings``,
    ``#US``, ``#GUID``, ``#Blob``.
    """
    md, res = make_dotnet_metadata(spec or DotnetSpec())
    pe_kwargs.setdefault("imports", {"mscoree.dll": ["_CorExeMain"]})
    return make_min_pe(clr_metadata=md, clr_resources=res, **pe_kwargs)


def guid_to_bytes(text: str) -> bytes:
    """Return the on-disk (mixed-endian) form of a ``{xxxxxxxx-...}`` GUID string."""
    return _guid_bytes(text)
