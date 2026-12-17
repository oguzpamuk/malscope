# ruff: noqa: E501 - fixture templates are long literal markup strings
"""Hand-written PDF fixture builder (stdlib only).

JavaScript in fixtures is ``app.alert('malscope-test')``; launch targets and
URIs point at ``.invalid`` hosts / non-existent files (CAT 11.1).

Public API::

    PdfBuilder().add(dict_text, stream=None, filters=()) -> obj_id
    PdfBuilder().build(root_id, *, version="1.7", header_prefix=b"", extra_updates=0,
                       trailing=b"", encrypt=False, prev_loop=False) -> bytes
    make_pdf(*, open_action_js=None, javascript=None, launch=None, uris=(),
             embedded_files=(), obfuscate_names=False, ...) -> bytes
    make_objstm_pdf(js) -> bytes        # active content only inside /ObjStm (PDF-009)
    encode_filters(data, filters) -> bytes
"""

from __future__ import annotations

import base64
import binascii
import zlib
from collections.abc import Sequence


def _ascii85(data: bytes) -> bytes:
    return base64.a85encode(data) + b"~>"


def encode_filters(data: bytes, filters: Sequence[str]) -> bytes:
    """Apply PDF filters so that decoding them in *listed* order yields ``data``."""
    out = data
    for name in reversed(filters):
        if name == "FlateDecode":
            out = zlib.compress(out)
        elif name == "ASCIIHexDecode":
            out = binascii.hexlify(out) + b">"
        elif name == "ASCII85Decode":
            out = _ascii85(out)
        else:
            raise ValueError(f"unsupported fixture filter {name}")
    return out


def pdf_string(text: str) -> str:
    """PDF literal string with escaping of ``\\``, ``(`` and ``)``."""
    return "(" + text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)") + ")"


class PdfBuilder:
    """Accumulates indirect objects and writes header, xref and trailer."""

    def __init__(self) -> None:
        self.objects: list[bytes] = []

    def add(self, dict_text: str, stream: bytes | None = None, filters: Sequence[str] = ()) -> int:
        """Add an object; returns its id. Streams get ``/Length`` and ``/Filter``."""
        obj_id = len(self.objects) + 1
        if stream is None:
            body = dict_text.encode("latin-1")
        else:
            data = encode_filters(stream, filters)
            filt = ""
            if filters:
                filt = " /Filter " + (
                    "[" + " ".join(f"/{f}" for f in filters) + "]"
                    if len(filters) > 1
                    else f"/{filters[0]}"
                )
            inner = dict_text.strip()
            inner = inner[2:-2] if inner.startswith("<<") and inner.endswith(">>") else inner
            body = (
                f"<<{inner} /Length {len(data)}{filt}>>\nstream\n".encode("latin-1")
                + data
                + b"\nendstream"
            )
        self.objects.append(body)
        return obj_id

    def set(self, obj_id: int, dict_text: str) -> None:
        """Replace a non-stream object (forward references)."""
        self.objects[obj_id - 1] = dict_text.encode("latin-1")

    def build(
        self,
        root_id: int,
        *,
        version: str = "1.7",
        header_prefix: bytes = b"",
        extra_updates: int = 0,
        trailing: bytes = b"",
        encrypt: bool = False,
        prev_loop: bool = False,
    ) -> bytes:
        """Serialise. ``extra_updates`` appends empty incremental updates (more ``%%EOF``)."""
        out = bytearray(header_prefix + f"%PDF-{version}\n%\xe2\xe3\xcf\xd3\n".encode("latin-1"))
        offsets = []
        for i, body in enumerate(self.objects, start=1):
            offsets.append(len(out))
            out += f"{i} 0 obj\n".encode() + body + b"\nendobj\n"
        xref = len(out)
        out += f"xref\n0 {len(self.objects) + 1}\n0000000000 65535 f \n".encode()
        out += b"".join(f"{o:010d} 00000 n \n".encode() for o in offsets)
        enc = " /Encrypt << /Filter /Standard /V 1 /R 2 /O <00> /U <00> /P -4 >>" if encrypt else ""
        prev = f" /Prev {xref}" if prev_loop else ""
        out += f"trailer\n<< /Size {len(self.objects) + 1} /Root {root_id} 0 R{enc}{prev} >>\nstartxref\n{xref}\n%%EOF\n".encode()
        for _ in range(extra_updates):
            upd = len(out)
            out += f"xref\n0 1\n0000000000 65535 f \ntrailer\n<< /Size {len(self.objects) + 1} /Root {root_id} 0 R /Prev {xref} >>\nstartxref\n{upd}\n%%EOF\n".encode()
        return bytes(out + trailing)


def _obfuscate(name: str) -> str:
    return name[0] + "".join(
        f"#{ord(c):02x}" if i == 1 else c for i, c in enumerate(name[1:], start=1)
    )


def make_pdf(
    *,
    open_action_js: str | None = None,
    javascript: str | None = None,
    launch: tuple[str, str] | None = None,
    uris: Sequence[str] = (),
    embedded_files: Sequence[tuple[str, bytes]] = (),
    obfuscate_names: bool = False,
    js_filters: Sequence[str] = ("FlateDecode",),
    page_text: str = "malscope test page",
    extra_objects: Sequence[str] = (),
    **build_kw: object,
) -> bytes:
    """Build a one-page PDF with optional active content.

    Args:
        open_action_js: ``/OpenAction << /S /JavaScript /JS (...) >>`` (PDF-001/002).
        javascript: a Names/JavaScript tree entry whose JS is a filtered stream.
        launch: ``(file, params)`` for a ``/Launch`` action (PDF-003).
        uris: link annotations with ``/URI`` actions.
        embedded_files: ``[(name, data)]`` ``/EmbeddedFile`` streams (PDF-004).
        obfuscate_names: write ``/J#61vaScript`` style names (PDF-007).
        build_kw: forwarded to :meth:`PdfBuilder.build`.
    """
    b = PdfBuilder()
    js_name = _obfuscate("/JavaScript") if obfuscate_names else "/JavaScript"
    catalog = b.add("<< >>")
    pages = b.add("<< >>")
    content = b.add(
        "<< >>", f"BT /F1 12 Tf 72 720 Td ({page_text}) Tj ET".encode(), ("FlateDecode",)
    )
    annots = []
    for uri in uris:
        annots.append(
            b.add(
                f"<< /Type /Annot /Subtype /Link /Rect [0 0 612 792] /A << /S /URI /URI {pdf_string(uri)} >> >>"
            )
        )
    annot_txt = f" /Annots [{' '.join(f'{a} 0 R' for a in annots)}]" if annots else ""
    page = b.add(
        f"<< /Type /Page /Parent {pages} 0 R /MediaBox [0 0 612 792] /Contents {content} 0 R{annot_txt} >>"
    )
    b.set(pages, f"<< /Type /Pages /Kids [{page} 0 R] /Count 1 >>")
    extras = []
    if open_action_js is not None:
        extras.append(f"/OpenAction << /S {js_name} /JS {pdf_string(open_action_js)} >>")
    if launch is not None:
        act = b.add(
            f"<< /S /Launch /F {pdf_string(launch[0])} /Win << /F {pdf_string(launch[0])} /P {pdf_string(launch[1])} >> >>"
        )
        extras.append(f"/AA << /O {act} 0 R >>")
    names = []
    if javascript is not None:
        js = b.add("<< >>", javascript.encode(), js_filters)
        action = b.add(f"<< /S {js_name} /JS {js} 0 R >>")
        names.append(f"/JavaScript << /Names [(js1) {action} 0 R] >>")
    if embedded_files:
        entries = []
        for name, data in embedded_files:
            ef = b.add(
                f"<< /Type /EmbeddedFile /Params << /Size {len(data)} >> >>", data, ("FlateDecode",)
            )
            spec = b.add(
                f"<< /Type /Filespec /F {pdf_string(name)} /UF {pdf_string(name)} /EF << /F {ef} 0 R >> >>"
            )
            entries.append(f"{pdf_string(name)} {spec} 0 R")
        names.append(f"/EmbeddedFiles << /Names [{' '.join(entries)}] >>")
    if names:
        extras.append(f"/Names << {' '.join(names)} >>")
    for text in extra_objects:
        b.add(text)
    b.set(catalog, f"<< /Type /Catalog /Pages {pages} 0 R {' '.join(extras)} >>")
    return b.build(catalog, **build_kw)  # type: ignore[arg-type]


def make_objstm_pdf(js: str = "app.alert('malscope-test')") -> bytes:
    """Active content (``/OpenAction`` JS) lives only inside an object stream (PDF-009)."""
    b = PdfBuilder()
    pages = b.add("<< /Type /Pages /Kids [] /Count 0 >>")
    inner = f"<< /Type /Catalog /Pages {pages} 0 R /OpenAction << /S /JavaScript /JS {pdf_string(js)} >> >>".encode()
    header = b"3 0 "
    objstm = b.add(
        f"<< /Type /ObjStm /N 1 /First {len(header)} >>", header + inner, ("FlateDecode",)
    )
    assert objstm == 2
    return b.build(3)


def make_deep_array_pdf(depth: int = 100_000) -> bytes:
    """A PDF whose single object is ``depth`` nested arrays (ST-16)."""
    b = PdfBuilder()
    b.add("[" * depth + "]" * depth)
    return b.build(1)


def make_filter_chain_pdf(layers: int = 6) -> bytes:
    """A stream with ``layers`` FlateDecode filters (ST-06 / PDF-009)."""
    b = PdfBuilder()
    root = b.add("<< /Type /Catalog >>")
    b.add("<< >>", b"malscope-test" * 10, ("FlateDecode",) * layers)
    return b.build(root)
