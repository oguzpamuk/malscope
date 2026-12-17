# ruff: noqa: E501 - fixture templates are long literal markup strings
"""MS-CFB (OLE2) writer, MS-OVBA compressor and Office stream builders (stdlib).

VBA "code" written here is plain *text* that is never executed; fixtures use
marker strings such as ``MsgBox "malscope-test"`` and call nothing.

Public API::

    make_cfb(streams, *, storage_clsids=None, root_clsid=None) -> bytes
    make_cfb_with_fat_cycle() -> bytes
    ovba_compress(data) -> bytes
    make_vba_streams(modules, *, prefix="", pcode_size=0) -> dict[str, bytes]
    make_vba_project_bin(modules, **kw) -> bytes        # OOXML vbaProject.bin
    make_ole_doc(*, vba_modules=None, extra_streams=None, ...) -> bytes  # .doc-like
    make_ole10native(label, data, *, src_path=..., tmp_path=...) -> bytes
    make_biff_workbook(sheets, *, auto_open=False, filepass=False) -> bytes
    make_property_set(props) -> bytes                   # \\x05SummaryInformation
    make_compobj(prog_id, user_type="") -> bytes        # \\x01CompObj

Streams are given as ``{"Macros/VBA/dir": b"..."}``; intermediate storages
are created automatically. Streams smaller than 4096 bytes go to the mini
stream, as MS-CFB requires.
"""

from __future__ import annotations

import struct
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field

SECTOR = 512
MINI = 64
CUTOFF = 4096
FREESECT, ENDOFCHAIN, FATSECT = 0xFFFFFFFF, 0xFFFFFFFE, 0xFFFFFFFD
NOSTREAM = 0xFFFFFFFF
CFB_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
CLSID_EQUATION3 = "{0002CE02-0000-0000-C000-000000000046}"
CLSID_WORD_DOC = "{00020906-0000-0000-C000-000000000046}"


def guid_bytes(text: str | None) -> bytes:
    """Return the on-disk form of a GUID string (zero GUID for ``None``)."""
    if not text:
        return b"\x00" * 16
    b = bytes.fromhex(text.strip("{}").replace("-", ""))
    return b[3::-1] + b[5:3:-1] + b[7:5:-1] + b[8:]


@dataclass
class _Node:
    name: str
    kind: int  # 1 storage, 2 stream, 5 root
    data: bytes = b""
    clsid: bytes = b"\x00" * 16
    children: list[_Node] = field(default_factory=list)
    sid: int = 0
    start: int = ENDOFCHAIN


def _key(node: _Node) -> tuple[int, str]:
    return (len(node.name), node.name.upper())


def _tree(
    streams: Mapping[str, bytes], storage_clsids: Mapping[str, str], root_clsid: str | None
) -> _Node:
    root = _Node("Root Entry", 5, clsid=guid_bytes(root_clsid))
    index: dict[str, _Node] = {"": root}
    for path, data in streams.items():
        parts = path.split("/")
        parent = root
        for depth in range(1, len(parts)):
            key = "/".join(parts[:depth])
            if key not in index:
                node = _Node(parts[depth - 1], 1, clsid=guid_bytes(storage_clsids.get(key)))
                parent.children.append(node)
                index[key] = node
            parent = index[key]
        parent.children.append(_Node(parts[-1], 2, data=data))
    return root


def _flatten(root: _Node) -> list[_Node]:
    order = [root]
    i = 0
    while i < len(order):
        order[i].children.sort(key=_key)
        order.extend(order[i].children)
        i += 1
    for sid, node in enumerate(order):
        node.sid = sid
    return order


def _chain(fat: list[int], start: int, count: int) -> None:
    for i in range(count):
        fat[start + i] = start + i + 1 if i < count - 1 else ENDOFCHAIN


def _dir_entry(node: _Node, right: int, child: int, size: int) -> bytes:
    name = node.name.encode("utf-16-le")[:62] + b"\x00\x00"
    return (
        name.ljust(64, b"\x00")
        + struct.pack("<HBBIII", len(name), node.kind, 1, NOSTREAM, right, child)
        + node.clsid
        + struct.pack("<IQQIQ", 0, 0, 0, node.start, size)
    )


def make_cfb(  # noqa: C901 - linear sector layout
    streams: Mapping[str, bytes],
    *,
    storage_clsids: Mapping[str, str] | None = None,
    root_clsid: str | None = None,
) -> bytes:
    """Write a version-3 compound file containing ``streams``.

    Siblings are linked as a right-leaning chain (all black), which every
    reader accepts; no red-black balancing is needed for fixtures.
    """
    order = _flatten(_tree(streams, storage_clsids or {}, root_clsid))
    mini = bytearray()
    big: list[_Node] = []
    for node in order:
        if node.kind != 2:
            continue
        if len(node.data) < CUTOFF:
            node.start = len(mini) // MINI if node.data else ENDOFCHAIN
            mini += node.data + b"\x00" * (-len(node.data) % MINI)
        else:
            big.append(node)
    minifat = [FREESECT] * (-(-len(mini) // MINI))
    for node in order:
        if node.kind == 2 and 0 < len(node.data) < CUTOFF:
            _chain(minifat, node.start, -(-len(node.data) // MINI))
    plan: list[tuple[str, object, int]] = []  # (what, obj, nsectors)
    for node in big:
        plan.append(("stream", node, -(-len(node.data) // SECTOR)))
    plan.append(("mini", None, -(-len(mini) // SECTOR)))
    plan.append(("minifat", None, -(-len(minifat) * 4 // SECTOR)))
    plan.append(("dir", None, -(-len(order) * 128 // SECTOR)))
    content = sum(n for _, _, n in plan)
    nfat = 1
    while nfat * (SECTOR // 4) < content + nfat:
        nfat += 1
    fat = [FREESECT] * (nfat * SECTOR // 4)
    pos = 0
    starts: dict[str, int] = {}
    for what, obj, n in plan:
        if n:
            _chain(fat, pos, n)
        if isinstance(obj, _Node):
            obj.start = pos
        else:
            starts[what] = pos if n else ENDOFCHAIN
        pos += n
    for i in range(nfat):
        fat[pos + i] = FATSECT
    order[0].start = starts["mini"]
    body = bytearray()
    for what, obj, n in plan:
        if isinstance(obj, _Node):
            chunk = obj.data
        elif what == "mini":
            chunk = bytes(mini)
        elif what == "minifat":
            chunk = struct.pack(f"<{len(minifat)}I", *minifat)
        else:
            chunk = _directory(order, len(mini))
        body += chunk + b"\x00" * (n * SECTOR - len(chunk))
    body += struct.pack(f"<{len(fat)}I", *fat)
    difat = list(range(pos, pos + nfat)) + [FREESECT] * (109 - nfat)
    header = (
        CFB_MAGIC
        + b"\x00" * 16
        + struct.pack("<HHHHH", 0x3E, 3, 0xFFFE, 9, 6)
        + b"\x00" * 6
        + struct.pack(
            "<IIIIIIIII",
            0,
            nfat,
            starts["dir"],
            0,
            CUTOFF,
            starts["minifat"],
            -(-len(minifat) * 4 // SECTOR),
            ENDOFCHAIN,
            0,
        )
        + struct.pack("<109I", *difat)
    )
    return header + bytes(body)


def _directory(order: list[_Node], mini_size: int) -> bytes:
    out = bytearray()
    for node in order:
        child = node.children[0].sid if node.children else NOSTREAM
        siblings = _parent_children(order, node)
        right = NOSTREAM
        if siblings:
            idx = siblings.index(node)
            right = siblings[idx + 1].sid if idx + 1 < len(siblings) else NOSTREAM
        size = mini_size if node.kind == 5 else len(node.data)
        out += _dir_entry(node, right, child, size)
    out += b"\x00" * (-len(out) % SECTOR)
    return bytes(out)


def _parent_children(order: list[_Node], node: _Node) -> list[_Node]:
    for parent in order:
        if node in parent.children:
            return parent.children
    return []


def make_cfb_with_fat_cycle() -> bytes:
    """A compound file whose large stream's FAT chain loops back to itself (ST-14)."""
    data = bytearray(make_cfb({"Big": b"A" * (CUTOFF + 10)}))
    nfat, first_fat = (
        struct.unpack_from("<I", data, 0x2C)[0],
        struct.unpack_from("<I", data, 0x4C)[0],
    )
    assert nfat >= 1
    fat_off = SECTOR + first_fat * SECTOR
    struct.pack_into("<I", data, fat_off + 4 * 1, 0)  # sector 1 -> sector 0 (cycle)
    return bytes(data)


# --------------------------------------------------------------------------- #
# MS-OVBA
# --------------------------------------------------------------------------- #


def _copy_token_params(dpos: int) -> tuple[int, int]:
    bitcount = max((dpos - 1).bit_length(), 4)
    return bitcount, (1 << (16 - bitcount)) + 2  # (offset bits, max length)


def _compress_chunk(chunk: bytes) -> bytes:
    out = bytearray()
    pos = 0
    while pos < len(chunk):
        flag_pos = len(out)
        out.append(0)
        for bit in range(8):
            if pos >= len(chunk):
                break
            best_len, best_off = 0, 0
            if pos > 0:
                bitcount, max_len = _copy_token_params(pos)
                max_off = min(pos, 1 << bitcount)
                for off in range(1, max_off + 1):
                    length = 0
                    while (
                        length < max_len
                        and pos + length < len(chunk)
                        and chunk[pos + length - off] == chunk[pos + length]
                    ):
                        length += 1
                    if length > best_len:
                        best_len, best_off = length, off
            if best_len >= 3:
                bitcount, _ = _copy_token_params(pos)
                token = ((best_off - 1) << (16 - bitcount)) | (best_len - 3)
                out += struct.pack("<H", token)
                out[flag_pos] |= 1 << bit
                pos += best_len
            else:
                out.append(chunk[pos])
                pos += 1
    return bytes(out)


def ovba_compress(data: bytes) -> bytes:
    """MS-OVBA 2.4.1 compression (greedy matcher, compressed chunks only)."""
    out = bytearray(b"\x01")
    for start in range(0, len(data), 4096):
        body = _compress_chunk(data[start : start + 4096])
        header = (len(body) + 2 - 3) | (0b011 << 12) | (1 << 15)
        out += struct.pack("<H", header) + body
    return bytes(out)


def _rec(rid: int, data: bytes) -> bytes:
    return struct.pack("<HI", rid, len(data)) + data


def _dir_stream(modules: Sequence[tuple[str, int]], project: str = "VBAProject") -> bytes:
    """Decompressed ``dir`` stream for ``[(module_name, text_offset)]``."""
    p = struct.pack
    d = _rec(0x01, p("<I", 1)) + _rec(0x02, p("<I", 0x409)) + _rec(0x14, p("<I", 0x409))
    d += _rec(0x03, p("<H", 1252)) + _rec(0x04, project.encode())
    d += _rec(0x05, b"") + _rec(0x40, b"") + _rec(0x06, b"") + _rec(0x3D, b"")
    d += _rec(0x07, p("<I", 0)) + _rec(0x08, p("<I", 0))
    d += p("<HIIH", 0x09, 4, 1, 0)  # PROJECTVERSION: Size is 4 but 6 bytes follow
    d += _rec(0x0C, b"") + _rec(0x3C, b"")
    d += _rec(0x0F, p("<H", len(modules))) + _rec(0x13, p("<H", 0xFFFF))
    for name, offset in modules:
        d += _rec(0x19, name.encode()) + _rec(0x47, name.encode("utf-16-le"))
        d += _rec(0x1A, name.encode()) + _rec(0x32, name.encode("utf-16-le"))
        d += _rec(0x1C, b"") + _rec(0x48, b"")
        d += _rec(0x31, p("<I", offset)) + _rec(0x1E, p("<I", 0)) + _rec(0x2C, p("<H", 0xFFFF))
        d += _rec(0x21, b"") + _rec(0x2B, b"")
    return d + _rec(0x10, b"")


def make_vba_streams(
    modules: Mapping[str, str] | Sequence[tuple[str, str]],
    *,
    prefix: str = "",
    pcode_size: int = 0,
) -> dict[str, bytes]:
    """Return the streams of a VBA project storage.

    Args:
        modules: ``{"Module1": "Sub AutoOpen()\\n...End Sub"}`` (text only).
        prefix: storage prefix, ``"Macros/"`` for Word ``.doc``; ``""`` for
            ``vbaProject.bin``.
        pcode_size: bytes of fake performance cache before the source
            (OFF-007 stomping heuristic fixtures).
    """
    items = list(modules.items()) if isinstance(modules, Mapping) else list(modules)
    streams: dict[str, bytes] = {}
    names: list[tuple[str, int]] = []
    for name, code in items:
        source = ovba_compress(
            code.replace("\r\n", "\n").replace("\n", "\r\n").encode("cp1252", "replace")
        )
        streams[f"{prefix}VBA/{name}"] = b"\x00" * pcode_size + source
        names.append((name, pcode_size))
    streams[f"{prefix}VBA/dir"] = ovba_compress(_dir_stream(names))
    streams[f"{prefix}VBA/_VBA_PROJECT"] = struct.pack("<HHBH", 0x61CC, 0xFFFF, 0, 0)
    project = "".join(f"Module={n}\r\n" for n, _ in items)
    streams[f"{prefix}PROJECT"] = (
        f'ID="{{00000000-0000-0000-0000-000000000000}}"\r\n{project}Name="VBAProject"\r\n'
    ).encode()
    streams[f"{prefix}PROJECTwm"] = (
        b"".join(n.encode() + b"\x00" + n.encode("utf-16-le") + b"\x00\x00" for n, _ in items)
        + b"\x00\x00"
    )
    return streams


def make_vba_project_bin(
    modules: Mapping[str, str] | Sequence[tuple[str, str]], **kw: int
) -> bytes:
    """``vbaProject.bin`` (OOXML) with the given modules."""
    return make_cfb(make_vba_streams(modules, prefix="", **kw))


# --------------------------------------------------------------------------- #
# Office streams
# --------------------------------------------------------------------------- #


def make_ole10native(
    label: str,
    data: bytes,
    *,
    src_path: str = "C:\\Users\\test\\Desktop\\",
    tmp_path: str = "C:\\Users\\test\\AppData\\Local\\Temp\\",
) -> bytes:
    """``\\x01Ole10Native`` stream (Package object) carrying ``data``."""
    src = (src_path + label).encode("cp1252", "replace") + b"\x00"
    tmp = (tmp_path + label).encode("cp1252", "replace") + b"\x00"
    body = struct.pack("<H", 2) + label.encode("cp1252", "replace") + b"\x00" + src
    body += struct.pack("<I", 0x00030000) + struct.pack("<I", len(tmp)) + tmp
    body += struct.pack("<I", len(data)) + data
    return struct.pack("<I", len(body)) + body


def make_compobj(prog_id: str, user_type: str = "") -> bytes:
    """``\\x01CompObj`` stream with user type, clipboard format and ProgID strings."""

    def lp(text: str) -> bytes:
        raw = text.encode("cp1252", "replace") + b"\x00" if text else b""
        return struct.pack("<I", len(raw)) + raw

    return (
        struct.pack("<HHII", 1, 0xFFFE, 0x0A03, 0xFFFFFFFF)
        + b"\x00" * 16
        + lp(user_type)
        + lp("")
        + lp(prog_id)
    )


def _biff(rtype: int, data: bytes) -> bytes:
    return struct.pack("<HH", rtype, len(data)) + data


def make_biff_workbook(
    sheets: Sequence[tuple[str, int, int]] = (("Sheet1", 0, 0),),
    *,
    auto_open: bool = False,
    filepass: bool = False,
) -> bytes:
    """Minimal BIFF8 ``Workbook`` stream.

    Args:
        sheets: ``[(name, sheet_type, visibility)]``; type 0 worksheet,
            1 Excel 4.0 macro sheet; visibility 0 visible, 1 hidden, 2 very hidden.
        auto_open: add a built-in ``Auto_Open`` NAME record.
        filepass: add a FILEPASS record (encrypted workbook).
    """
    out = _biff(0x0809, struct.pack("<HHHHII", 0x0600, 0x0005, 0, 0, 0, 0))
    if filepass:
        out += _biff(0x002F, struct.pack("<H", 1) + b"\x00" * 52)
    for name, stype, vis in sheets:
        raw = name.encode("latin-1", "replace")
        out += _biff(0x0085, struct.pack("<IBBBB", 0, vis, stype, len(raw), 0) + raw)
    if auto_open:
        out += _biff(
            0x0018, struct.pack("<HBBHHHBBBB", 0x0020, 0, 1, 0, 0, 0, 0, 0, 0, 0) + b"\x00\x01"
        )
    return out + _biff(0x000A, b"")


def make_property_set(props: Mapping[int, str]) -> bytes:
    """``\\x05SummaryInformation`` with VT_LPSTR properties (2 title, 4 author, 8 last author...)."""
    entries = sorted(props.items())
    values = b""
    offsets = []
    base = 8 + 8 * len(entries)
    for _, text in entries:
        offsets.append(base + len(values))
        raw = text.encode("cp1252", "replace") + b"\x00"
        raw += b"\x00" * (-len(raw) % 4)
        values += struct.pack("<II", 0x1E, len(raw)) + raw
    section = b"".join(
        struct.pack("<II", pid, off) for (pid, _), off in zip(entries, offsets, strict=True)
    )
    section = struct.pack("<II", base + len(values), len(entries)) + section + values
    fmtid = guid_bytes("{F29F85E0-4FF9-1068-AB91-08002B27B3D9}")
    return (
        struct.pack("<HHI", 0xFFFE, 0, 0x00020006)
        + b"\x00" * 16
        + struct.pack("<I", 1)
        + fmtid
        + struct.pack("<I", 48)
        + section
    )


def make_ole_doc(
    *,
    vba_modules: Mapping[str, str] | None = None,
    extra_streams: Mapping[str, bytes] | None = None,
    storage_clsids: Mapping[str, str] | None = None,
    summary: Mapping[int, str] | None = None,
    encrypted_package: bool = False,
    pcode_size: int = 0,
) -> bytes:
    """A Word-97-like compound file (``WordDocument`` + ``1Table``).

    ``encrypted_package`` adds ``EncryptionInfo``/``EncryptedPackage``
    streams (OFF-016) instead of ``WordDocument``.
    """
    streams: dict[str, bytes] = {}
    if encrypted_package:
        streams["EncryptionInfo"] = struct.pack("<HHI", 4, 4, 0x40) + b"\x00" * 64
        streams["EncryptedPackage"] = struct.pack("<Q", 512) + bytes(
            (i * 37) & 0xFF for i in range(512)
        )
    else:
        streams["WordDocument"] = struct.pack("<HH", 0xA5EC, 0xC1) + b"\x00" * 508
        streams["1Table"] = b"\x00" * 64
    if summary:
        streams["\x05SummaryInformation"] = make_property_set(summary)
    if vba_modules:
        streams.update(make_vba_streams(vba_modules, prefix="Macros/", pcode_size=pcode_size))
    streams.update(extra_streams or {})
    return make_cfb(streams, storage_clsids=storage_clsids, root_clsid=CLSID_WORD_DOC)


def make_ole_xls(sheets: Sequence[tuple[str, int, int]], **kw: bool) -> bytes:
    """An Excel-97-like compound file with a BIFF8 ``Workbook`` stream."""
    return make_cfb({"Workbook": make_biff_workbook(sheets, **kw)})


def make_ole_package_object(label: str, data: bytes) -> bytes:
    """A standalone OLE object (as found in ``oleObject1.bin``) with Ole10Native."""
    return make_cfb(
        {"\x01Ole10Native": make_ole10native(label, data), "\x01CompObj": make_compobj("Package")},
        root_clsid="{0003000C-0000-0000-C000-000000000046}",
    )


def make_equation_object(native: bytes = b"\x1c\x00\x00\x00\x02\x00" + b"\x00" * 22) -> bytes:
    """OLE object with the Equation.3 CLSID and an ``Equation Native`` stream (OFF-014)."""
    return make_cfb(
        {"Equation Native": native, "\x01CompObj": make_compobj("Equation.3")},
        root_clsid=CLSID_EQUATION3,
    )
