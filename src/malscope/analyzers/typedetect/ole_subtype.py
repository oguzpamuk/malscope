"""OLE2 sub-type from directory entries (stdlib CFB reader)."""

from __future__ import annotations

from malscope.analyzers._cfb import Cfb
from malscope.core.filetypes import FileType

__all__ = ["classify_cfb"]

_MSI_CLSIDS = frozenset(
    {
        "{000C1084-0000-0000-C000-000000000046}",
        "{000C1086-0000-0000-C000-000000000046}",
        "{000C108A-0000-0000-C000-000000000046}",
    }
)


def classify_cfb(cfb: Cfb) -> tuple[FileType, str]:
    """Return ``(real_type, subtype)`` for a parsed compound file."""
    names = {e.path.lower() for e in cfb.entries if e.path}
    top = {n.split("/")[0] for n in names}
    root_clsid = cfb.root.clsid if cfb.root else None
    if root_clsid in _MSI_CLSIDS or any(n and "䡀" <= n[0] <= "䣿" for n in top):
        return FileType.MSI, "msi"
    checks = (
        ("worddocument", "doc"),
        ("workbook", "xls"),
        ("book", "xls"),
        ("powerpoint document", "ppt"),
        ("encryptedpackage", "encrypted_ooxml"),
    )
    for stream, subtype in checks:
        if stream in top:
            return FileType.OLE_OFFICE, subtype
    if any(n.startswith("__substg1.0_") for n in top):
        return FileType.OLE_OFFICE, "msg"
    if "vba" in top or any(n.endswith("/vba/dir") for n in names):
        return FileType.OLE_OFFICE, "vba_project"
    if "\x01ole10native" in top or "equation native" in top or "\x01compobj" in top:
        return FileType.OLE_OFFICE, "ole_object"
    return FileType.OLE_OFFICE, "cfb"
