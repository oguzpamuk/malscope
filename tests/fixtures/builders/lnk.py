"""MS-SHLLINK (.lnk) fixture builder (stdlib only).

Commands in fixtures only print text and point at non-existent
``malscope-test.invalid.exe`` targets or documentation IPs (CAT 11.1).

Public API::

    make_lnk(*, target=..., args=None, ...) -> bytes
    LNK_CLSID, SW_SHOWMINNOACTIVE

Field order follows MS-SHLLINK 2.1-2.5: ShellLinkHeader, LinkTargetIDList,
LinkInfo, StringData, ExtraData, terminal block, then optional appended data.
"""

from __future__ import annotations

import struct
from collections.abc import Sequence

LNK_CLSID = bytes.fromhex("0114020000000000c000000000000046")
SW_SHOWNORMAL, SW_SHOWMAXIMIZED, SW_SHOWMINNOACTIVE = 1, 3, 7
POWERSHELL = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"
_MY_COMPUTER = bytes.fromhex("e04fd020ea3a6910a2d808002b30309d")


def _sd(text: str | None, unicode: bool) -> bytes:
    if text is None:
        return b""
    raw = text.encode("utf-16-le") if unicode else text.encode("cp1252", "replace")
    return struct.pack("<H", len(text)) + raw


def _idlist(path: str) -> bytes:
    """Shell item IDs: My Computer, drive, then one file-entry item per component."""
    items = [b"\x1f\x50" + _MY_COMPUTER]
    drive, _, rest = path.partition("\\")
    items.append(b"\x2f" + (drive + "\\").encode().ljust(22, b"\x00"))
    comps = [c for c in rest.split("\\") if c]
    for i, comp in enumerate(comps):
        kind = 0x32 if i == len(comps) - 1 else 0x31
        short = comp[:12].upper().encode("ascii", "replace") + b"\x00"
        short += b"\x00" * (len(short) % 2)
        long_name = comp.encode("utf-16-le") + b"\x00\x00"
        ext = (
            struct.pack("<HHI", 0, 9, 0xBEEF0004) + b"\x00" * 38 + long_name + struct.pack("<H", 0)
        )
        ext = struct.pack("<H", len(ext)) + ext[2:]
        items.append(bytes([kind, 0]) + struct.pack("<IHHH", 0, 0, 0, 0x20) + short + ext)
    body = b"".join(struct.pack("<H", len(it) + 2) + it for it in items) + b"\x00\x00"
    return struct.pack("<H", len(body)) + body


def _link_info(local_path: str | None, net_name: str | None, serial: int = 0x1234ABCD) -> bytes:
    hdr_size = 0x1C
    flags = (1 if local_path else 0) | (2 if net_name else 0)
    vol = b""
    base = b""
    cnrl = b""
    if local_path:
        label = b"MALSCOPE\x00"
        vol = struct.pack("<IIII", 16 + len(label), 3, serial, 16) + label
        base = local_path.encode("cp1252", "replace") + b"\x00"
    if net_name:
        name = net_name.encode("cp1252", "replace") + b"\x00"
        cnrl = struct.pack("<IIIII", 20 + len(name), 2, 20, 0, 0x00020000) + name
    vol_off = hdr_size if vol else 0
    base_off = hdr_size + len(vol) if base else 0
    cnrl_off = hdr_size + len(vol) + len(base) if cnrl else 0
    suffix_off = hdr_size + len(vol) + len(base) + len(cnrl)
    body = vol + base + cnrl + b"\x00"
    total = hdr_size + len(body)
    return (
        struct.pack("<IIIIIII", total, hdr_size, flags, vol_off, base_off, cnrl_off, suffix_off)
        + body
    )


def _env_block(sig: int, value: str) -> bytes:
    ansi = value.encode("cp1252", "replace")[:259].ljust(260, b"\x00")
    uni = value.encode("utf-16-le")[:518].ljust(520, b"\x00")
    return struct.pack("<II", 0x314, sig) + ansi + uni


def _tracker(machine_id: str, mac: bytes) -> bytes:
    # Droid file id is a version-1 UUID whose node field carries the MAC address.
    file_id = bytes(8) + b"\x80\x00" + mac
    volume_id = bytes(range(16))
    droid = volume_id + file_id
    return (
        struct.pack("<IIII", 0x60, 0xA0000003, 0x58, 0)
        + machine_id.encode()[:15].ljust(16, b"\x00")
        + droid
        + droid
    )


def make_lnk(  # noqa: C901 - linear structure assembly
    *,
    target: str | None = POWERSHELL,
    idlist_path: str | None = None,
    args: str | None = None,
    working_dir: str | None = None,
    relative_path: str | None = None,
    icon: str | None = None,
    icon_index: int = 0,
    show_cmd: int = SW_SHOWNORMAL,
    name: str | None = None,
    env_target: str | None = None,
    icon_env: str | None = None,
    net_name: str | None = None,
    tracker: tuple[str, bytes] | None = ("malscope-pc", bytes.fromhex("005056c00001")),
    known_folder: bytes | None = None,
    unicode: bool = True,
    file_attributes: int = 0x20,
    append: bytes = b"",
    extra_blocks: Sequence[bytes] = (),
) -> bytes:
    """Build a .lnk file.

    Args:
        target: LinkInfo ``LocalBasePath`` (``None`` disables LinkInfo).
        idlist_path: path encoded as a LinkTargetIDList (``C:\\Windows\\...``).
        args: ``COMMAND_LINE_ARGUMENTS`` (e.g. ``" " * 300 + "-w hidden ..."``).
        icon / icon_env: ``ICON_LOCATION`` / IconEnvironmentDataBlock.
        env_target: EnvironmentVariableDataBlock target (``%COMSPEC%``).
        net_name: CommonNetworkRelativeLink NetName (``\\\\203.0.113.10\\share``).
        tracker: (MachineID, MAC) for the TrackerDataBlock; ``None`` omits it.
        append: bytes after the terminal block (LNK-005).
    """
    flags = 0x80 if unicode else 0
    flags |= 0x01 if idlist_path else 0
    flags |= 0x02 if (target or net_name) else 0
    for bit, value in (
        (0x04, name),
        (0x08, relative_path),
        (0x10, working_dir),
        (0x20, args),
        (0x40, icon),
    ):
        if value is not None:
            flags |= bit
    flags |= 0x200 if env_target else 0
    flags |= 0x4000 if icon_env else 0
    header = struct.pack(
        "<I16sIIQQQIiIHHII",
        0x4C,
        LNK_CLSID,
        flags,
        file_attributes,
        0x01DA3C4C00000000,
        0x01DA3C4C00000000,
        0x01DA3C4C00000000,
        0,
        icon_index,
        show_cmd,
        0,
        0,
        0,
        0,
    )
    out = header
    if idlist_path:
        out += _idlist(idlist_path)
    if target or net_name:
        out += _link_info(target, net_name)
    for value in (name, relative_path, working_dir, args, icon):
        out += _sd(value, unicode)
    if env_target:
        out += _env_block(0xA0000001, env_target)
    if icon_env:
        out += _env_block(0xA0000007, icon_env)
    if tracker is not None:
        out += _tracker(*tracker)
    if known_folder is not None:
        out += struct.pack("<II", 0x1C, 0xA000000B) + known_folder + struct.pack("<I", 0)
    for block in extra_blocks:
        out += block
    out += b"\x00\x00\x00\x00"
    return out + append
