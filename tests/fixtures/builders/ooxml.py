# ruff: noqa: E501 - fixture templates are long literal markup strings
"""OOXML (docx/docm/xlsx/xlsm/pptx/pptm) fixture builder (stdlib zipfile).

Public API::

    make_ooxml(kind="docx", *, body_text=..., vba_modules=None, remote_template=None,
               external_rels=(), dde=None, embeddings=None, hidden_sheets=(),
               macrosheet=False, auto_open_name=False, core_props=None,
               xxe_part=None, ppt_action=None, extra_parts=None) -> bytes

All targets in fixtures use ``.invalid`` hosts or RFC 5737 IPs.
"""

from __future__ import annotations

import io
import zipfile
from collections.abc import Mapping, Sequence

from .ole import make_vba_project_bin

R = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
PKG_R = "http://schemas.openxmlformats.org/package/2006/relationships"
CT_NS = "http://schemas.openxmlformats.org/package/2006/content-types"
W_NS = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
REL = {
    "attachedTemplate": f"{R}/attachedTemplate",
    "oleObject": f"{R}/oleObject",
    "hyperlink": f"{R}/hyperlink",
    "image": f"{R}/image",
    "frame": f"{R}/frame",
    "officeDocument": f"{R}/officeDocument",
    "settings": f"{R}/settings",
    "worksheet": f"{R}/worksheet",
    "slide": f"{R}/slide",
    "vbaProject": "http://schemas.microsoft.com/office/2006/relationships/vbaProject",
    "package": f"{R}/package",
    "xlMacrosheet": "http://schemas.microsoft.com/office/2006/relationships/xlMacrosheet",
    "core": "http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties",
}
_MAIN = {
    "docx": (
        "word/document.xml",
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml",
    ),
    "docm": ("word/document.xml", "application/vnd.ms-word.document.macroEnabled.main+xml"),
    "xlsx": (
        "xl/workbook.xml",
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml",
    ),
    "xlsm": ("xl/workbook.xml", "application/vnd.ms-excel.sheet.macroEnabled.main+xml"),
    "pptx": (
        "ppt/presentation.xml",
        "application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml",
    ),
    "pptm": (
        "ppt/presentation.xml",
        "application/vnd.ms-powerpoint.presentation.macroEnabled.main+xml",
    ),
}


def _rels(items: Sequence[tuple[str, str, str, bool]]) -> str:
    body = "".join(
        f'<Relationship Id="{rid}" Type="{typ}" Target="{tgt}"'
        + (' TargetMode="External"' if ext else "")
        + "/>"
        for rid, typ, tgt, ext in items
    )
    return f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="{PKG_R}">{body}</Relationships>'


def _rels_path(part: str) -> str:
    folder, _, name = part.rpartition("/")
    return f"{folder}/_rels/{name}.rels" if folder else f"_rels/{name}.rels"


def _word_document(body_text: str, dde: str | None) -> str:
    field = (
        f'<w:p><w:r><w:fldChar w:fldCharType="begin"/></w:r><w:r><w:instrText xml:space="preserve"> {dde[:4]}</w:instrText></w:r>'
        f'<w:r><w:instrText xml:space="preserve">{dde[4:]} </w:instrText></w:r><w:r><w:fldChar w:fldCharType="end"/></w:r></w:p>'
        if dde
        else ""
    )
    return (
        f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?><w:document xmlns:w="{W_NS}" xmlns:r="{R}">'
        f"<w:body><w:p><w:r><w:t>{body_text}</w:t></w:r></w:p>{field}</w:body></w:document>"
    )


def _workbook(
    hidden: Sequence[str], macrosheet: bool, auto_open_name: bool
) -> tuple[str, list[tuple[str, str, str, bool]]]:
    sheets = ['<sheet name="Sheet1" sheetId="1" r:id="rId1"/>']
    rels = [("rId1", REL["worksheet"], "worksheets/sheet1.xml", False)]
    for i, name in enumerate(hidden, start=2):
        sheets.append(f'<sheet name="{name}" sheetId="{i}" state="veryHidden" r:id="rId{i}"/>')
        rels.append((f"rId{i}", REL["worksheet"], "worksheets/sheet1.xml", False))
    if macrosheet:
        n = len(sheets) + 1
        sheets.append(f'<sheet name="Macro1" sheetId="{n}" state="hidden" r:id="rId{n}"/>')
        rels.append((f"rId{n}", REL["xlMacrosheet"], "macrosheets/sheet1.xml", False))
    names = (
        '<definedNames><definedName name="_xlnm.Auto_Open">Macro1!$A$1</definedName></definedNames>'
        if auto_open_name
        else ""
    )
    xml = (
        f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
        f'xmlns:r="{R}"><sheets>{"".join(sheets)}</sheets>{names}</workbook>'
    )
    return xml, rels


def make_ooxml(  # noqa: C901 - one linear package layout
    kind: str = "docx",
    *,
    body_text: str = "malscope test document",
    vba_modules: Mapping[str, str] | None = None,
    remote_template: str | None = None,
    external_rels: Sequence[tuple[str, str, str]] = (),
    dde: str | None = None,
    embeddings: Mapping[str, bytes] | None = None,
    hidden_sheets: Sequence[str] = (),
    macrosheet: bool = False,
    auto_open_name: bool = False,
    core_props: Mapping[str, str] | None = None,
    xxe_part: str | None = None,
    ppt_action: str | None = None,
    extra_parts: Mapping[str, bytes] | None = None,
) -> bytes:
    """Build an OOXML package.

    Args:
        kind: ``docx``/``docm``/``xlsx``/``xlsm``/``pptx``/``pptm``.
        vba_modules: adds ``vbaProject.bin`` (MS-OVBA compressed sources).
        remote_template: ``word/_rels/settings.xml.rels`` attachedTemplate
            target with ``TargetMode="External"`` (OFF-009).
        external_rels: ``[(source_part, rel_type_key_or_uri, target)]`` with
            ``TargetMode="External"`` (OFF-010/011).
        dde: field code split over two runs, e.g. ``"DDEAUTO malscope-test.invalid.exe"``.
        embeddings: ``{"oleObject1.bin": bytes}`` under ``<app>/embeddings/``.
        hidden_sheets / macrosheet / auto_open_name: workbook features (xlsx/xlsm).
        core_props: ``{"creator": "...", "lastModifiedBy": "..."}``.
        xxe_part: part name whose XML gets a DOCTYPE with an external entity (ST-18).
        ppt_action: ``ppaction://program`` style click action on slide 1 (OFF-019).
    """
    main, main_ct = _MAIN[kind]
    app = main.split("/")[0]
    parts: dict[str, bytes] = {}
    overrides = {f"/{main}": main_ct}
    defaults = {
        "rels": "application/vnd.openxmlformats-package.relationships+xml",
        "xml": "application/xml",
    }
    rels: dict[str, list[tuple[str, str, str, bool]]] = {
        "": [("rId1", REL["officeDocument"], main, False)]
    }
    main_rels: list[tuple[str, str, str, bool]] = []
    if app == "word":
        parts[main] = _word_document(body_text, dde).encode()
        parts["word/settings.xml"] = f'<?xml version="1.0"?><w:settings xmlns:w="{W_NS}"/>'.encode()
        main_rels.append(("rIdS", REL["settings"], "settings.xml", False))
        if remote_template:
            rels["word/settings.xml"] = [("rId1", REL["attachedTemplate"], remote_template, True)]
    elif app == "xl":
        xml, wb_rels = _workbook(hidden_sheets, macrosheet, auto_open_name)
        parts[main] = xml.encode()
        main_rels += wb_rels
        parts["xl/worksheets/sheet1.xml"] = (
            b'<?xml version="1.0"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData/></worksheet>'
        )
        if macrosheet:
            parts["xl/macrosheets/sheet1.xml"] = (
                b'<?xml version="1.0"?><xm:macrosheet xmlns:xm="http://schemas.microsoft.com/office/excel/2006/main"><sheetData><row r="1"><c r="A1"><f>EXEC("malscope-test.invalid.exe")</f></c></row></sheetData></xm:macrosheet>'
            )
    else:
        parts[main] = (
            f'<?xml version="1.0"?><p:presentation xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" xmlns:r="{R}"/>'.encode()
        )
        main_rels.append(("rId1", REL["slide"], "slides/slide1.xml", False))
        action = (
            f'<a:hlinkClick xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" r:id="rIdA" action="{ppt_action}"/>'
            if ppt_action
            else ""
        )
        parts["ppt/slides/slide1.xml"] = (
            f'<?xml version="1.0"?><p:sld xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" xmlns:r="{R}"><p:cSld><p:spTree>{action}<p:txBody>{body_text}</p:txBody></p:spTree></p:cSld></p:sld>'.encode()
        )
        if ppt_action:
            rels["ppt/slides/slide1.xml"] = [
                ("rIdA", f"{R}/hyperlink", "malscope-test.invalid.exe", True)
            ]
    if vba_modules:
        parts[f"{app}/vbaProject.bin"] = make_vba_project_bin(vba_modules)
        defaults["bin"] = "application/vnd.ms-office.vbaProject"
        main_rels.append(("rIdV", REL["vbaProject"], "vbaProject.bin", False))
    for i, (name, data) in enumerate((embeddings or {}).items()):
        parts[f"{app}/embeddings/{name}"] = data
        defaults.setdefault("bin", "application/vnd.openxmlformats-officedocument.oleObject")
        main_rels.append((f"rIdE{i}", REL["oleObject"], f"embeddings/{name}", False))
    for i, (source, typ, target) in enumerate(external_rels):
        rels.setdefault(source, []).append((f"rIdX{i}", REL.get(typ, typ), target, True))
    if core_props:
        props = "".join(
            f"<dc:{k}>{v}</dc:{k}>" if k in ("creator", "title") else f"<cp:{k}>{v}</cp:{k}>"
            for k, v in core_props.items()
        )
        parts["docProps/core.xml"] = (
            '<?xml version="1.0"?><cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" '
            f'xmlns:dc="http://purl.org/dc/elements/1.1/">{props}</cp:coreProperties>'
        ).encode()
        rels[""].append(("rId2", REL["core"], "docProps/core.xml", False))
    rels.setdefault(main, []).extend(main_rels)
    parts.update(extra_parts or {})
    if xxe_part:
        original = parts.get(xxe_part, b"<root/>").decode()
        body = original.split("?>", 1)[-1]
        parts[xxe_part] = (
            '<?xml version="1.0"?><!DOCTYPE r [<!ENTITY x SYSTEM "http://canary.invalid/x">]>'
            + body
        ).encode()
    ct = "".join(f'<Default Extension="{e}" ContentType="{t}"/>' for e, t in defaults.items())
    ct += "".join(f'<Override PartName="{p}" ContentType="{t}"/>' for p, t in overrides.items())
    content_types = f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Types xmlns="{CT_NS}">{ct}</Types>'
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(zipfile.ZipInfo("[Content_Types].xml", (2024, 1, 1, 0, 0, 0)), content_types)
        for source, items in rels.items():
            zf.writestr(
                zipfile.ZipInfo(
                    _rels_path(source) if source else "_rels/.rels", (2024, 1, 1, 0, 0, 0)
                ),
                _rels(items),
            )
        for name, data in parts.items():
            info = zipfile.ZipInfo(name, (2024, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            zf.writestr(info, data)
    return buf.getvalue()
