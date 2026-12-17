"""``elf`` analyzer: stdlib ELF32/64 (LE/BE) header, segment, section and dynamic parser.

DWARF is never parsed and ``ldd`` is never invoked (SEC-34). ``.dynsym`` is
read from the section table; without sections it falls back to
``DT_SYMTAB``/``DT_STRTAB`` with a bounded count heuristic.
"""

from __future__ import annotations

from malscope.analyzers._common import Buf, clamp, decode, parse_guard
from malscope.analyzers._register import register
from malscope.analyzers.base import AnalyzerInput, AnalyzerSpec
from malscope.core.errors import ParseFailed
from malscope.core.filetypes import FileType
from malscope.core.modelkeys import ELF
from malscope.core.parsed import ElfModel, ElfSegment

__all__ = ["analyze_elf"]

_MAX_PH = 4096
_MAX_SH = 65535
_MAX_SYMS = 200_000
_PT_INTERP, _PT_DYNAMIC, _PT_GNU_STACK = 3, 2, 0x6474E551
_SHT_DYNSYM = 11
_DT_NEEDED, _DT_STRTAB, _DT_SYMTAB, _DT_STRSZ, _DT_SONAME, _DT_RPATH, _DT_RUNPATH = (
    1,
    5,
    6,
    10,
    14,
    15,
    29,
)


class _Elf:
    def __init__(self, buf: Buf) -> None:
        ident = buf.clamped(0, 16)
        if ident[:4] != b"\x7fELF" or ident[4] not in (1, 2) or ident[5] not in (1, 2):
            raise ParseFailed("elf", "bad ident")
        self.buf = buf
        self.is64 = ident[4] == 2
        self.e = "<" if ident[5] == 1 else ">"
        w = "Q" if self.is64 else "I"
        self.w = w
        fmt = f"{self.e}HHI{w}{w}{w}IHHHHHH"
        (
            self.e_type,
            self.machine,
            _v,
            self.entry,
            self.phoff,
            self.shoff,
            _flags,
            _eh,
            self.phentsize,
            self.phnum,
            self.shentsize,
            self.shnum,
            self.shstrndx,
        ) = buf.unpack(fmt, 16)

    def segments(self) -> list[ElfSegment]:
        out: list[ElfSegment] = []
        size = 56 if self.is64 else 32
        if self.phentsize < size:
            return out
        for i in range(min(self.phnum, _MAX_PH)):
            off = self.phoff + i * self.phentsize
            if off + size > self.buf.size:
                break
            if self.is64:
                t, fl, o, _va, _pa, fs, ms, _al = self.buf.unpack(f"{self.e}IIQQQQQQ", off)
            else:
                t, o, _va, _pa, fs, ms, fl, _al = self.buf.unpack(f"{self.e}IIIIIIII", off)
            out.append(ElfSegment(t, fl, o, fs, ms))
        return out

    def vaddr_to_off(self, vaddr: int) -> int | None:
        size = 56 if self.is64 else 32
        for i in range(min(self.phnum, _MAX_PH)):
            off = self.phoff + i * self.phentsize
            if off + size > self.buf.size:
                break
            if self.is64:
                t, _fl, o, va, _pa, fs, _ms, _al = self.buf.unpack(f"{self.e}IIQQQQQQ", off)
            else:
                t, o, va, _pa, fs, _ms, _fl, _al = self.buf.unpack(f"{self.e}IIIIIIII", off)
            if t == 1 and va <= vaddr < va + fs:
                return o + vaddr - va
        return None

    def sections(self) -> list[tuple[str, int, int, int, int, int]]:
        """``(name, type, offset, size, link, entsize)``; empty if the table is bad."""
        size = 64 if self.is64 else 40
        if not self.shoff or self.shentsize < size or self.shoff >= self.buf.size:
            return []
        count = clamp(self.shnum, 0, (self.buf.size - self.shoff) // self.shentsize, _MAX_SH)
        raw = []
        for i in range(count):
            off = self.shoff + i * self.shentsize
            if self.is64:
                name, typ, _f, _a, o, sz, link, _inf, _al, ent = self.buf.unpack(
                    f"{self.e}IIQQQQIIQQ", off
                )
            else:
                name, typ, _f, _a, o, sz, link, _inf, _al, ent = self.buf.unpack(
                    f"{self.e}IIIIIIIIII", off
                )
            raw.append((name, typ, o, sz, link, ent))
        strtab = raw[self.shstrndx] if self.shstrndx < len(raw) else None
        out = []
        for name, typ, o, sz, link, ent in raw:
            label = (
                decode(self.buf.cstr(strtab[2] + name, 256)) if strtab and name < strtab[3] else ""
            )
            out.append((label, typ, o, sz, link, ent))
        return out


def _symbols(
    elf: _Elf, sym_off: int, count: int, str_off: int, str_size: int, *, strict: bool = False
) -> tuple[list[str], list[str]]:
    ent = 24 if elf.is64 else 16
    defined: list[str] = []
    undefined: list[str] = []
    for i in range(1, min(count, _MAX_SYMS)):
        o = sym_off + i * ent
        if o + ent > elf.buf.size:
            break
        if elf.is64:
            name, _info, _other, shndx = elf.buf.unpack(f"{elf.e}IBBH", o)
        else:
            name, _v, _s, _info, _other, shndx = elf.buf.unpack(f"{elf.e}IIIBBH", o)
        if name >= str_size and strict:
            break
        if not name or name >= str_size:
            continue
        label = decode(elf.buf.cstr(str_off + name, 512))
        (defined if shndx else undefined).append(label)
    return defined, undefined


def _dynamic(elf: _Elf, segs: list[ElfSegment]) -> list[tuple[int, int]]:
    dyn = next((s for s in segs if s.p_type == _PT_DYNAMIC), None)
    if dyn is None:
        return []
    ent = 16 if elf.is64 else 8
    out = []
    for i in range(min(dyn.filesz // ent, 4096)):
        o = dyn.offset + i * ent
        if o + ent > elf.buf.size:
            break
        tag, val = elf.buf.unpack(f"{elf.e}q{elf.w}" if elf.is64 else f"{elf.e}iI", o)
        if tag == 0:
            break
        out.append((tag, val))
    return out


def _dyn_strings(
    elf: _Elf, dyn: list[tuple[int, int]]
) -> tuple[list[str], list[str], int | None, int]:
    strtab = next((v for t, v in dyn if t == _DT_STRTAB), None)
    strsz = next((v for t, v in dyn if t == _DT_STRSZ), 0)
    str_off = elf.vaddr_to_off(strtab) if strtab is not None else None
    if str_off is None:
        str_off = strtab if strtab is not None and strtab < elf.buf.size else None
    needed: list[str] = []
    rpath: list[str] = []
    for tag, val in dyn:
        if str_off is None or tag not in (_DT_NEEDED, _DT_RPATH, _DT_RUNPATH):
            continue
        text = decode(elf.buf.cstr(str_off + val, 1024))
        if tag == _DT_NEEDED:
            needed.append(text)
        else:
            rpath.extend(p for p in text.split(":") if p)
    return needed, rpath, str_off, strsz


def analyze_elf(inp: AnalyzerInput) -> ElfModel:
    """Produce the :class:`ElfModel`."""
    with parse_guard("elf"):
        elf = _Elf(Buf(inp.data.buffer(), "elf"))
        segs = elf.segments()
        sections = elf.sections()
        inp.budget.check()
        interp = None
        seg_i = next((s for s in segs if s.p_type == _PT_INTERP), None)
        if seg_i is not None:
            interp = decode(elf.buf.cstr(seg_i.offset, min(seg_i.filesz, 4096)))
        dyn = _dynamic(elf, segs)
        needed, rpath, str_off, strsz = _dyn_strings(elf, dyn)
        defined: list[str] = []
        undefined: list[str] = []
        dynsym = next((s for s in sections if s[1] == _SHT_DYNSYM), None)
        if dynsym is not None and dynsym[4] < len(sections):
            link = sections[dynsym[4]]
            defined, undefined = _symbols(
                elf, dynsym[2], dynsym[3] // (24 if elf.is64 else 16), link[2], link[3]
            )
        elif str_off is not None:
            symtab = next((v for t, v in dyn if t == _DT_SYMTAB), None)
            sym_off = elf.vaddr_to_off(symtab) if symtab is not None else None
            if sym_off is not None:
                bounds = [
                    o
                    for o in (str_off, *(sg.offset for sg in segs if sg.offset > 0))
                    if o > sym_off
                ]
                end = min(bounds, default=elf.buf.size)
                count = (end - sym_off) // (24 if elf.is64 else 16)
                defined, undefined = _symbols(elf, sym_off, count, str_off, strsz, strict=True)
        stack = next((s for s in segs if s.p_type == _PT_GNU_STACK), None)
        modinfo: dict[str, str] = {}
        mi = next((s for s in sections if s[0] == ".modinfo"), None)
        if mi is not None:
            for item in elf.buf.clamped(mi[2], min(mi[3], 65536)).split(b"\x00"):
                key, sep, value = decode(item).partition("=")
                if sep and len(modinfo) < 256:
                    modinfo.setdefault(key, value)
        return ElfModel(
            is_64bit=elf.is64,
            machine=elf.machine,
            e_type=elf.e_type,
            segments=tuple(segs),
            section_names=tuple(s[0] for s in sections),
            section_count=elf.shnum,
            interpreter=interp,
            needed=tuple(needed),
            rpath=tuple(rpath),
            dynsym=tuple(defined + undefined),
            has_exec_stack=bool(stack is not None and stack.flags & 1),
            shoff=elf.shoff,
            shentsize=elf.shentsize,
            shstrndx=elf.shstrndx,
            phoff=elf.phoff,
            phentsize=elf.phentsize,
            dynsym_exports=tuple(defined),
            dynsym_imports=tuple(undefined),
            modinfo=modinfo,
        )


register("elf", AnalyzerSpec(key=ELF, applies_to=frozenset({FileType.ELF}), fn=analyze_elf))
