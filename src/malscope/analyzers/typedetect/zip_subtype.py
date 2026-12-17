"""CL 3.3.2: ZIP container sub-type from central-directory names only."""

from __future__ import annotations

from collections.abc import Sequence

from malscope.core.filetypes import FileType

__all__ = ["classify_zip_names"]


def _office(names: set[str], app: str) -> str:
    macro = f"{app}/vbaproject.bin" in names
    table = {"word": ("docx", "docm"), "xl": ("xlsx", "xlsm"), "ppt": ("pptx", "pptm")}
    return table[app][int(macro)]


def classify_zip_names(  # noqa: C901 - CL 3.3.2 decision table
    raw_names: Sequence[bytes],
) -> tuple[FileType, str | None]:
    """Return ``(real_type, subtype)`` for a ZIP given its entry names."""
    names = {n.decode("utf-8", "replace").replace("\\", "/").lower() for n in raw_names}
    if "[content_types].xml" in names:
        for app in ("word", "xl", "ppt"):
            if any(n.startswith(app + "/") for n in names):
                if app == "xl" and "xl/workbook.bin" in names:
                    return FileType.OOXML, "xlsb"
                return FileType.OOXML, _office(names, app)
        # OPC packages that are not Office documents (BUG-11): the content-types
        # part alone does not make an OOXML document.
        if "appxmanifest.xml" in names or "appxblockmap.xml" in names:
            return FileType.ZIP, "msix"
        if "extension.vsixmanifest" in names:
            return FileType.ZIP, "vsix"
        if any(n.endswith(".nuspec") and "/" not in n for n in names):
            return FileType.ZIP, "nuget"
        return FileType.OOXML, "ooxml"
    if "androidmanifest.xml" in names and any(
        n.startswith("classes") and n.endswith(".dex") for n in names
    ):
        return FileType.APK, "apk"
    if any(n.startswith("base/manifest/") for n in names):
        return FileType.APK, "aab"
    if "meta-inf/manifest.mf" in names and any(n.endswith(".class") for n in names):
        return FileType.JAR, "jar"
    if "appxmanifest.xml" in names or "appxblockmap.xml" in names:
        return FileType.ZIP, "msix"
    if "mimetype" in names and (
        "meta-inf/manifest.xml" in names or "content.xml" in names or "styles.xml" in names
    ):
        return FileType.ZIP, "odf"
    if "extension.vsixmanifest" in names:
        return FileType.ZIP, "vsix"
    if any(n.endswith(".nuspec") for n in names):
        return FileType.ZIP, "nuget"
    if any(".dist-info/" in n for n in names):
        return FileType.ZIP, "wheel"
    if "manifest.json" in names:
        return FileType.ZIP, "browser_extension"
    return FileType.ZIP, None
