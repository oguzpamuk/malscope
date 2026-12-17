r"""``rtf`` analyzer: iterative, bounded RTF tokenizer (SEC-15/46, RTF-001..005).

Tokens are matched with a single anchored regex from a moving position (no
recursion). Group depth is tracked with a counter; content deeper than
``max_parse_depth`` is still counted but not interpreted (ST-16). ``\binN``
runs are skipped with ``N`` clamped to the remaining data. ``\objdata`` hex is
decoded with interleaved noise counted (RTF-004 c) and parsed as OLE1.
"""

from __future__ import annotations

import binascii
import re
import struct
from collections.abc import Iterator
from dataclasses import dataclass, field

from malscope.analyzers._cfb import CFB_MAGIC, Cfb
from malscope.analyzers._common import decode, parse_guard
from malscope.analyzers._oleobj import find_moniker_urls, parse_ole1, parse_ole10native
from malscope.analyzers._register import register
from malscope.analyzers.base import AnalyzerInput, AnalyzerSpec
from malscope.core.errors import ModelUnavailable, ParseFailed
from malscope.core.filetypes import FileType
from malscope.core.modelkeys import RTF
from malscope.core.parsed import RtfModel, RtfObject
from malscope.safety.limits import Budget, Limits

__all__ = ["RtfObjectData", "analyze_rtf", "iter_rtf_objects", "tokenize_rtf"]

_TOKEN = re.compile(
    rb"\\bin(-?\d{1,10}) ?|\\([a-zA-Z]{1,32})(-?\d{1,10})? ?|\\'([0-9a-fA-F]{2})"
    rb"|\\[^a-zA-Z]|[{}]|[^\\{}]{1,65536}"
)
_HEX = re.compile(rb"[0-9a-fA-F]")
_MAGICS = (("MZ", b"MZ"), ("%PDF", b"%PDF"), ("OLE2", CFB_MAGIC), ("PK", b"PK\x03\x04"))
_MAX_DEST_TEXT = 1 << 20
_KNOWN = frozenset(
    [
        "rtf",
        "ansi",
        "mac",
        "pc",
        "pca",
        "ansicpg",
        "deff",
        "deflang",
        "deflangfe",
        "adeflang",
        "uc",
        "u",
        "fonttbl",
        "f",
        "fnil",
        "froman",
        "fswiss",
        "fmodern",
        "fscript",
        "fdecor",
        "ftech",
        "fbidi",
        "fcharset",
        "fprq",
        "colortbl",
        "red",
        "green",
        "blue",
        "stylesheet",
        "s",
        "cs",
        "ds",
        "ts",
        "sbasedon",
        "snext",
        "sqformat",
        "spriority",
        "styrsid",
        "info",
        "title",
        "subject",
        "author",
        "operator",
        "keywords",
        "comment",
        "doccomm",
        "creatim",
        "revtim",
        "printim",
        "buptim",
        "yr",
        "mo",
        "dy",
        "hr",
        "min",
        "sec",
        "version",
        "vern",
        "edmins",
        "nofpages",
        "nofwords",
        "nofchars",
        "nofcharsws",
        "id",
        "generator",
        "template",
        "viewkind",
        "viewscale",
        "paperw",
        "paperh",
        "margl",
        "margr",
        "margt",
        "margb",
        "gutter",
        "widowctrl",
        "ftnbj",
        "aenddoc",
        "noxlattoyen",
        "expshrtn",
        "noultrlspc",
        "dntblnsbdb",
        "nospaceforul",
        "formshade",
        "horzdoc",
        "dgmargin",
        "dghspace",
        "dgvspace",
        "dghorigin",
        "dgvorigin",
        "dghshow",
        "dgvshow",
        "jexpand",
        "viewbksp",
        "pgbrdrhead",
        "pgbrdrfoot",
        "splytwnine",
        "ftnlytwnine",
        "htmautsp",
        "nolnhtadjtbl",
        "useltbaln",
        "alntblind",
        "lytcalctblwd",
        "lyttblrtgr",
        "lnbrkrule",
        "nobrkwrptbl",
        "snaptogridincell",
        "allowfieldendsel",
        "wrppunct",
        "asianbrkrule",
        "rsidroot",
        "newtblstyruls",
        "nogrowautofit",
        "fet",
        "sectd",
        "linex",
        "endnhere",
        "sectlinegrid",
        "sectdefaultcl",
        "pard",
        "plain",
        "par",
        "line",
        "tab",
        "page",
        "sect",
        "cell",
        "row",
        "intbl",
        "trowd",
        "cellx",
        "clbrdrt",
        "clbrdrl",
        "clbrdrb",
        "clbrdrr",
        "brdrs",
        "brdrw",
        "brdrcf",
        "ql",
        "qr",
        "qc",
        "qj",
        "li",
        "ri",
        "fi",
        "sb",
        "sa",
        "sl",
        "slmult",
        "b",
        "i",
        "ul",
        "ulnone",
        "strike",
        "fs",
        "cf",
        "cb",
        "highlight",
        "lang",
        "langfe",
        "langnp",
        "langfenp",
        "loch",
        "hich",
        "dbch",
        "insrsid",
        "charrsid",
        "rsid",
        "pararsid",
        "sectrsid",
        "tblrsid",
        "rsidtbl",
        "nowidctlpar",
        "wrapdefault",
        "aspalpha",
        "aspnum",
        "faauto",
        "adjustright",
        "rin",
        "lin",
        "itap",
        "rtlch",
        "ltrch",
        "alang",
        "afs",
        "ab",
        "ai",
        "cgrid",
        "object",
        "objemb",
        "objlink",
        "objautlink",
        "objsub",
        "objpub",
        "objicemb",
        "objhtml",
        "objocx",
        "objupdate",
        "objclass",
        "objname",
        "objtime",
        "objdata",
        "objw",
        "objh",
        "objscalex",
        "objscaley",
        "objcropt",
        "objcropb",
        "objcropl",
        "objcropr",
        "objsetsize",
        "objalign",
        "objtransy",
        "result",
        "field",
        "fldinst",
        "fldrslt",
        "flddirty",
        "fldedit",
        "fldlock",
        "fldpriv",
        "bkmkstart",
        "bkmkend",
        "pict",
        "pngblip",
        "jpegblip",
        "wmetafile",
        "emfblip",
        "picw",
        "pich",
        "picwgoal",
        "pichgoal",
        "picscalex",
        "picscaley",
        "bin",
        "shp",
        "shpinst",
        "shptxt",
        "sp",
        "sn",
        "sv",
        "nonshppict",
        "shppict",
        "header",
        "footer",
        "headerl",
        "headerr",
        "footerl",
        "footerr",
        "footnote",
        "annotation",
        "atnid",
        "atnauthor",
        "listtable",
        "list",
        "listlevel",
        "listoverridetable",
        "listoverride",
        "ls",
        "ilvl",
        "levelnfc",
        "leveljc",
        "levelfollow",
        "levelstartat",
        "leveltext",
        "levelnumbers",
        "listid",
        "listtemplateid",
        "themedata",
        "colorschememapping",
        "latentstyles",
        "lsdlockedexcept",
        "datastore",
        "xmlnstbl",
        "xmlns",
        "mmathPr",
        "defchp",
        "defpap",
        "pnseclvl",
        "panose",
        "falt",
        "fname",
        "upr",
        "ud",
        "pntext",
        "pn",
        "pnlvlblt",
        "pnf",
        "pnindent",
        "zwj",
        "zwnj",
        "ltrpar",
        "rtlpar",
        "ltrsect",
        "rtlsect",
        "endash",
        "emdash",
        "bullet",
        "lquote",
        "rquote",
        "ldblquote",
        "rdblquote",
        "emspace",
        "enspace",
        "qmspace",
        "keepn",
        "keep",
        "outlinelevel",
        "tx",
        "tqr",
        "tqc",
        "tldot",
        "sbauto",
        "saauto",
        "contextualspace",
        "noproof",
        "caps",
        "scaps",
        "v",
        "expnd",
        "expndtw",
        "kerning",
        "charscalex",
        "super",
        "sub",
        "nosupersub",
        "up",
        "dn",
        "cchs",
        "ftnalt",
        "ftnstart",
        "margmirror",
        "pgnstart",
        "titlepg",
        "vertalt",
        "sbknone",
        "pgwsxn",
        "pghsxn",
        "marglsxn",
        "margrsxn",
        "margtsxn",
        "margbsxn",
        "guttersxn",
        "headery",
        "footery",
        "colsx",
        "endnotes",
        "ftnrstcont",
        "aftnrstcont",
    ]
)


@dataclass
class _ObjState:
    offset: int
    depth: int
    objclass: list[str] = field(default_factory=list)
    hex_chars: list[bytes] = field(default_factory=list)
    data_offset: int | None = None
    objdata_depth: int | None = None
    noise: int = 0
    flags: set[str] = field(default_factory=set)


@dataclass
class _Scan:
    max_depth: int = 0
    bin_count: int = 0
    total: int = 0
    unknown: int = 0
    unusual: dict[str, int] = field(default_factory=dict)
    template: list[str] | None = None
    template_done: str | None = None
    fldinst: list[str] = field(default_factory=list)
    objects: list[_ObjState] = field(default_factory=list)
    ignorable_hex: list[bytes] = field(default_factory=list)


@dataclass(frozen=True, slots=True)
class RtfObjectData:
    r"""One parsed object and its decoded ``\\objdata`` bytes."""

    model: RtfObject
    data: bytes


class _Tokenizer:
    def __init__(self, data: bytes, budget: Budget, limits: Limits) -> None:
        self.data = data
        self.budget = budget
        self.limits = limits
        self.scan = _Scan()
        self.depth = 0
        self.dest: list[str | None] = []  # destination per open group
        self.ignorable: list[bool] = []
        self.pending_star = False
        self.field_depth: int | None = None
        self.fld_parts: list[str] = []
        self.fld_len = 0
        self.obj: _ObjState | None = None
        # Running totals: no ``sum(map(len, ...))`` per token (SECBUG-03a, O(n) not O(n^2)).
        self.template_len = 0
        self.ignorable_len = 0
        self.objclass_len = 0

    def run(self) -> _Scan:
        data, pos, end = self.data, 0, len(self.data)
        steps = 0
        while pos < end:
            m = _TOKEN.match(data, pos)
            if m is None:
                pos += 1
                continue
            pos = m.end()
            steps += 1
            if steps & 0xFFF == 0:
                self.budget.check()
            if m.group(1) is not None:
                n = max(0, min(int(m.group(1)), end - pos))
                self.scan.bin_count += 1
                pos += n
                continue
            self._token(m)
        if self.obj is not None:
            self.scan.objects.append(self.obj)
        return self.scan

    def _token(self, m: re.Match[bytes]) -> None:
        tok = m.group(0)
        if tok == b"{":
            self._open()
        elif tok == b"}":
            self._close()
        elif m.group(2) is not None:
            self._word(m.group(2).decode("ascii"), m.group(3))
        elif tok == b"\\*":
            self.pending_star = True
        elif m.group(4) is not None:
            self._text(bytes([int(m.group(4), 16)]), escaped=True)
        else:
            self._text(tok, escaped=False)

    def _open(self) -> None:
        self.depth += 1
        self.scan.max_depth = max(self.scan.max_depth, self.depth)
        self.dest.append(None)
        self.ignorable.append(False)
        self.pending_star = False

    def _close(self) -> None:
        if not self.dest:
            return
        dest = self.dest.pop()
        self.ignorable.pop()
        if dest == "template" and self.scan.template is not None:
            self.scan.template_done = "".join(self.scan.template).strip()
        if self.field_depth is not None and self.depth == self.field_depth:
            self.scan.fldinst.append("".join(self.fld_parts).strip()[:4096])
            self.field_depth = None
            self.fld_parts = []
            self.fld_len = 0
        if self.obj is not None and self.obj.objdata_depth == self.depth:
            self.obj.objdata_depth = None
        if self.obj is not None and self.depth == self.obj.depth:
            self.scan.objects.append(self.obj)
            self.obj = None
        self.depth -= 1

    def _word(self, word: str, _param: bytes | None) -> None:
        self.scan.total += 1
        if word not in _KNOWN:
            self.scan.unknown += 1
            if len(self.scan.unusual) < 64:
                self.scan.unusual[word] = self.scan.unusual.get(word, 0) + 1
        if self.obj is not None and self.obj.objdata_depth is not None:
            self.obj.noise += 1
        if self.dest and self.dest[-1] is None:
            self.dest[-1] = word
            if self.pending_star:
                self.ignorable[-1] = True
        self.pending_star = False
        if self.depth > self.limits.max_parse_depth:
            return
        self._special(word)

    def _special(self, word: str) -> None:
        if word == "object" and self.obj is None:
            self.obj = _ObjState(offset=0, depth=self.depth)
            self.objclass_len = 0
        elif word == "objdata" and self.obj is not None:
            self.obj.objdata_depth = self.depth
        elif word == "objclass" and self.obj is not None:
            self.obj.flags.add("objclass_pending")
        elif word.startswith("obj") and self.obj is not None:
            self.obj.flags.add(word)
        elif word == "template" and self.scan.template is None:
            self.scan.template = []
        elif word == "fldinst" and self.field_depth is None:
            self.field_depth = self.depth
            self.fld_parts = []
            self.fld_len = 0

    def _dest_text(self, dest: str | None, text: str) -> bool:
        """Append ``text`` to a collected destination; running totals keep it O(n)."""
        if dest == "objclass" and self.obj is not None:
            if self.objclass_len < _MAX_DEST_TEXT:
                self.objclass_len += len(text)
                self.obj.objclass.append(text)
        elif dest == "template" and self.scan.template is not None:
            if self.template_len < _MAX_DEST_TEXT:
                self.template_len += len(text)
                self.scan.template.append(text)
        elif self.field_depth is not None and dest == "fldinst":
            if self.fld_len < _MAX_DEST_TEXT:
                self.fld_len += len(text)
                self.fld_parts.append(text)
        else:
            return False
        return True

    def _text(self, raw: bytes, *, escaped: bool) -> None:
        if self.depth > self.limits.max_parse_depth or not self.dest:
            return
        dest = self.dest[-1]
        if self.obj is not None and self.obj.objdata_depth is not None and not escaped:
            hexdigits = b"".join(_HEX.findall(raw))
            if len(raw.strip()) != len(hexdigits) or len(raw) != len(raw.strip()):
                self.obj.noise += 1
            self.obj.hex_chars.append(hexdigits)
            return
        text = decode(raw, "cp1252")
        if self._dest_text(dest, text):
            return
        if (
            self.ignorable
            and self.ignorable[-1]
            and len(raw) >= 16
            and self.ignorable_len < (1 << 22)
        ):
            self.ignorable_len += len(raw)
            self.scan.ignorable_hex.append(raw)


def tokenize_rtf(data: bytes, budget: Budget, limits: Limits) -> _Scan:
    """Run the tokenizer over ``data`` and return the raw scan state."""
    return _Tokenizer(data, budget, limits).run()


def _header_variant(data: bytes) -> str:
    head = data.lstrip()[:6]
    if head.startswith(b"{\\rtf1"):
        return "rtf1"
    if head.startswith(b"{\\rtf"):
        return "rtf"
    return "rt" if head.startswith(b"{\\rt") else "none"


def _object_model(obj: _ObjState, decoded: bytes) -> RtfObject:
    class_name = clsid = native_name = None
    urls: list[str] = []
    monikers: list[str] = []
    try:
        ole1 = parse_ole1(decoded)
        class_name = ole1.class_name
        native = decoded[ole1.native_offset : ole1.native_offset + ole1.native_size]
        if native.startswith(CFB_MAGIC):
            try:
                cfb = Cfb.parse(native, max_stream=1 << 20, name="rtf")
                clsid = cfb.root.clsid if cfb.root else None
            except ModelUnavailable:
                pass
        if class_name.lower() == "package" and native:
            native_name = parse_ole10native(struct.pack("<I", len(native)) + native).label
    except (ValueError, struct.error):
        pass
    urls, pairs = find_moniker_urls(decoded)
    monikers = list(dict.fromkeys(c for c, _ in pairs))
    objclass = "".join(obj.objclass).strip() or None
    return RtfObject(
        offset=obj.offset,
        objclass=objclass,
        objupdate="objupdate" in obj.flags,
        data_offset=obj.data_offset,
        data_size=len(decoded),
        clsid=clsid,
        class_name=class_name,
        moniker_clsids=tuple(monikers),
        urls=tuple(urls),
        autolink="objautlink" in obj.flags,
        hex_noise=obj.noise,
        native_filename=native_name,
    )


def _decode_hex(chars: list[bytes], max_out: int) -> bytes:
    raw = b"".join(chars)[: max_out * 2]
    if len(raw) % 2:
        raw = raw[:-1]
    return binascii.unhexlify(raw)


def iter_rtf_objects(
    data: bytes, budget: Budget, limits: Limits, scan: _Scan | None = None
) -> Iterator[RtfObjectData]:
    r"""Yield every ``\\object`` with its decoded ``\\objdata`` (bounded per object)."""
    st = scan or tokenize_rtf(data, budget, limits)
    positions = [m.start() for m in re.finditer(rb"\\object\b", data[: 64 * 1024 * 1024])]
    data_pos = [m.end() for m in re.finditer(rb"\\objdata\b", data[: 64 * 1024 * 1024])]
    for i, obj in enumerate(st.objects):
        obj.offset = positions[i] if i < len(positions) else 0
        obj.data_offset = data_pos[i] if i < len(data_pos) else None
        decoded = _decode_hex(obj.hex_chars, limits.max_child_in_memory)
        budget.consume(len(decoded))
        yield RtfObjectData(_object_model(obj, decoded), decoded)


def _ignorable_magics(st: _Scan) -> list[str]:
    found: list[str] = []
    for raw in st.ignorable_hex:
        digits = b"".join(_HEX.findall(raw))[: 1 << 16]
        try:
            blob = binascii.unhexlify(digits[: len(digits) // 2 * 2])
        except binascii.Error:
            continue
        found += [name for name, magic in _MAGICS if magic in blob and name not in found]
    return found


def analyze_rtf(inp: AnalyzerInput) -> RtfModel:
    """Produce the :class:`RtfModel`."""
    with parse_guard("rtf"):
        data = inp.data.read(0, inp.data.size)
        if _header_variant(data) == "none":
            raise ParseFailed("rtf", "no {\\rt header")
        st = tokenize_rtf(data, inp.budget, inp.limits)
        objects = [o.model for o in iter_rtf_objects(data, inp.budget, inp.limits, st)]
        return RtfModel(
            objects=tuple(objects),
            template=(
                st.template_done
                if st.template_done is not None
                else ("".join(st.template).strip() if st.template else None)
            ),
            header_variant=_header_variant(data),
            max_group_depth=st.max_depth,
            control_words_unusual=tuple(sorted(st.unusual)),
            field_instructions=tuple(st.fldinst),
            bin_count=st.bin_count,
            control_word_total=st.total,
            unknown_control_words=st.unknown,
            ignorable_magics=tuple(_ignorable_magics(st)),
        )


register("rtf", AnalyzerSpec(key=RTF, applies_to=frozenset({FileType.RTF}), fn=analyze_rtf))
