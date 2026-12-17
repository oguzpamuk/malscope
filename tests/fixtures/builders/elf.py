"""Minimal, harmless ELF builder (stdlib only, CAT 11.2).

``_start`` is a single ``int3`` (``CC``); no syscall code is ever emitted.

Public API::

    make_min_elf(...) -> bytes
    SegmentSpec

Layout: ELF header, program headers, then ``.interp``, ``.dynstr``,
``.dynsym``, ``.dynamic``, ``.text``, ``.rodata``, ``.modinfo``,
``.shstrtab`` and the section header table (omitted with ``strip_sections``).
"""

from __future__ import annotations

import struct
from collections.abc import Sequence
from dataclasses import dataclass

PT_LOAD, PT_DYNAMIC, PT_INTERP, PT_GNU_STACK = 1, 2, 3, 0x6474E551
PF_X, PF_W, PF_R = 1, 2, 4
ET_EXEC, ET_DYN, ET_REL = 2, 3, 1


@dataclass(frozen=True)
class SegmentSpec:
    """Extra program header; ``offset``/``size`` default to the whole file."""

    p_type: int
    flags: int
    offset: int | None = None
    size: int | None = None


class _Sections:
    def __init__(self) -> None:
        self.items: list[tuple[str, int, int, bytes, int, int, int]] = (
            []
        )  # name,type,flags,data,link,entsize,addr

    def add(
        self,
        name: str,
        sh_type: int,
        data: bytes,
        *,
        flags: int = 2,
        link: int = 0,
        entsize: int = 0,
    ) -> int:
        self.items.append((name, sh_type, flags, data, link, entsize, 0))
        return len(self.items)  # index (null section is 0)


def _dynsym(
    names: Sequence[tuple[str, bool]], dynstr: bytearray, is64: bool, text_idx: int
) -> bytes:
    out = b"\x00" * (24 if is64 else 16)
    for name, defined in names:
        off = len(dynstr)
        dynstr += name.encode() + b"\x00"
        shndx = text_idx if defined else 0
        if is64:
            out += struct.pack(
                "<IBBHQQ", off, 0x12, 0, shndx, 0x1000 if defined else 0, 1 if defined else 0
            )
        else:
            out += struct.pack(
                "<IIIBBH", off, 0x1000 if defined else 0, 1 if defined else 0, 0x12, 0, shndx
            )
    return out


def make_min_elf(  # noqa: C901 - one linear layout routine
    *,
    is_64bit: bool = True,
    e_type: int = ET_EXEC,
    machine: int | None = None,
    load_flags: int = PF_R | PF_X,
    segments: Sequence[SegmentSpec] = (),
    interp: str | None = "/lib64/ld-linux-x86-64.so.2",
    needed: Sequence[str] = (),
    rpath: str | None = None,
    runpath: str | None = None,
    soname: str | None = None,
    dynsym: Sequence[tuple[str, bool]] = (),
    rodata: bytes = b"",
    modinfo: dict[str, str] | None = None,
    exec_stack: bool = False,
    strip_sections: bool = False,
    bad_shstrndx: bool = False,
    append: bytes = b"",
) -> bytes:
    """Build an ELF image.

    Args:
        dynsym: ``[(name, defined)]``; defined symbols are *exports*.
        segments: extra program headers (e.g. RWX ``PT_LOAD``).
        load_flags: flags of the main ``PT_LOAD`` (``7`` = RWX).
        exec_stack: ``PT_GNU_STACK`` with ``PF_X``.
        strip_sections: ``e_shnum = e_shoff = 0`` (ELF-002).
        bad_shstrndx: ``e_shstrndx >= e_shnum``.
        modinfo: ``.modinfo`` key/values (kernel module, ELF-008).
    """
    is64 = is_64bit
    machine = machine if machine is not None else (0x3E if is64 else 0x03)
    ehsize, phentsize, shentsize = (64, 56, 64) if is64 else (52, 32, 40)
    base = 0x400000 if e_type == ET_EXEC else 0
    dynamic_wanted = bool(needed or rpath or runpath or soname or dynsym)
    n_ph = 1 + int(interp is not None) + int(dynamic_wanted) + 1 + len(segments)
    secs = _Sections()
    dynstr = bytearray(b"\x00")
    pos = ehsize + phentsize * n_ph
    layout: list[tuple[int, int]] = []  # (offset, size) per section in order of secs.items
    blobs = bytearray()

    def place(data: bytes, align: int = 8) -> int:
        nonlocal pos
        pad = -pos % align
        blobs.extend(b"\x00" * pad)
        pos += pad
        off = pos
        blobs.extend(data)
        pos += len(data)
        layout.append((off, len(data)))
        return off

    interp_off = 0
    if interp is not None:
        secs.add(".interp", 1, interp.encode() + b"\x00")
        interp_off = place(interp.encode() + b"\x00", 1)
    text_index_guess = int(interp is not None) + (3 if dynamic_wanted else 0) + 1
    dyn_tags: list[tuple[int, int]] = []
    if dynamic_wanted:
        for lib in needed:
            dyn_tags.append((1, len(dynstr)))
            dynstr += lib.encode() + b"\x00"
        for tag, val in ((15, rpath), (29, runpath), (14, soname)):
            if val is not None:
                dyn_tags.append((tag, len(dynstr)))
                dynstr += val.encode() + b"\x00"
        sym = _dynsym(dynsym, dynstr, is64, text_index_guess)
        dynstr_idx = secs.add(".dynstr", 3, bytes(dynstr))
        dynstr_off = place(bytes(dynstr), 1)
        secs.add(".dynsym", 11, sym, link=dynstr_idx, entsize=24 if is64 else 16)
        dynsym_off = place(sym)
        dyn_tags += [
            (5, base + dynstr_off),
            (6, base + dynsym_off),
            (10, len(dynstr)),
            (11, 24 if is64 else 16),
            (0, 0),
        ]
        fmt = "<qQ" if is64 else "<iI"
        dyn = b"".join(struct.pack(fmt, t, v) for t, v in dyn_tags)
        secs.add(".dynamic", 6, dyn, flags=3, link=dynstr_idx, entsize=16 if is64 else 8)
        dyn_off = place(dyn)
    secs.add(".text", 1, b"\xcc", flags=6)
    text_off = place(b"\xcc", 16)
    secs.add(".rodata", 1, rodata or b"malscope-test\x00")
    place(rodata or b"malscope-test\x00")
    if modinfo:
        mi = b"".join(f"{k}={v}".encode() + b"\x00" for k, v in modinfo.items())
        secs.add(".modinfo", 1, mi)
        place(mi)
    shstr = bytearray(b"\x00")
    name_offs = []
    for name, *_ in secs.items:
        name_offs.append(len(shstr))
        shstr += name.encode() + b"\x00"
    name_offs.append(len(shstr))
    shstr += b".shstrtab\x00"
    secs.add(".shstrtab", 3, bytes(shstr), flags=0)
    place(bytes(shstr), 1)
    shoff = pos + (-pos % 8)
    blobs.extend(b"\x00" * (-pos % 8))
    file_end = shoff + shentsize * (len(secs.items) + 1)
    # Program headers.
    ph_fmt = "<IIQQQQQQ" if is64 else "<IIIIIIII"

    def ph(p_type: int, flags: int, off: int, size: int) -> bytes:
        if is64:
            return struct.pack(
                ph_fmt, p_type, flags, off, base + off, base + off, size, size, 0x1000
            )
        return struct.pack(ph_fmt, p_type, off, base + off, base + off, size, size, flags, 0x1000)

    phdrs = ph(PT_LOAD, load_flags, 0, file_end)
    if interp is not None:
        phdrs += ph(PT_INTERP, PF_R, interp_off, len(interp) + 1)
    if dynamic_wanted:
        phdrs += ph(PT_DYNAMIC, PF_R | PF_W, dyn_off, len(dyn))
    phdrs += ph(PT_GNU_STACK, PF_R | PF_W | (PF_X if exec_stack else 0), 0, 0)
    for seg in segments:
        phdrs += ph(
            seg.p_type, seg.flags, seg.offset or 0, seg.size if seg.size is not None else file_end
        )
    # Section headers.
    sh = b"\x00" * shentsize
    for i, ((_, sh_type, flags, _data, link, entsize, _), (off, size)) in enumerate(
        zip(secs.items, layout, strict=True)
    ):
        if is64:
            sh += struct.pack(
                "<IIQQQQIIQQ",
                name_offs[i],
                sh_type,
                flags,
                base + off if flags & 2 else 0,
                off,
                size,
                link,
                0,
                1,
                entsize,
            )
        else:
            sh += struct.pack(
                "<IIIIIIIIII",
                name_offs[i],
                sh_type,
                flags,
                base + off if flags & 2 else 0,
                off,
                size,
                link,
                0,
                1,
                entsize,
            )
    shnum = len(secs.items) + 1
    shstrndx = shnum + 5 if bad_shstrndx else shnum - 1
    ident = b"\x7fELF" + bytes([2 if is64 else 1, 1, 1, 0]) + b"\x00" * 8
    entry = base + text_off
    if is64:
        hdr = ident + struct.pack(
            "<HHIQQQIHHHHHH",
            e_type,
            machine,
            1,
            entry,
            ehsize,
            0 if strip_sections else shoff,
            0,
            ehsize,
            phentsize,
            n_ph,
            shentsize,
            0 if strip_sections else shnum,
            0 if strip_sections else shstrndx,
        )
    else:
        hdr = ident + struct.pack(
            "<HHIIIIIHHHHHH",
            e_type,
            machine,
            1,
            entry,
            ehsize,
            0 if strip_sections else shoff,
            0,
            ehsize,
            phentsize,
            n_ph,
            shentsize,
            0 if strip_sections else shnum,
            0 if strip_sections else shstrndx,
        )
    out = hdr + phdrs + bytes(blobs)
    if not strip_sections:
        out += sh
    return out + append
