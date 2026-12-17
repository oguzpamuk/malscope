"""Text-oriented extractors: ``lnk_cmdline``, ``html_scripts``, ``encoded_blobs``.

``encoded_blobs`` finds long base64/hex runs in text views, decodes them with
pure bounded transforms (SEC-33), optionally gunzips/inflates the result and
emits a child whose ``decode_chain`` records every step; the walker counts the
chain against ``max_decode_layers`` (ST-07). PowerShell ``-enc`` payloads are
decoded as UTF-16LE and typed ``ps1``.
"""

from __future__ import annotations

import re
from collections.abc import Iterator

from malscope.core.enums import LocationKind
from malscope.core.errors import BudgetExceeded, ModelUnavailable
from malscope.core.filetypes import GROUPS, FileType
from malscope.core.modelkeys import HTML, LNK, TEXT
from malscope.core.models import LimitEvent
from malscope.extractors._base import child, limit_event, register_extractor
from malscope.extractors.base import ChildCandidate, ExtractInput
from malscope.extractors.decoders import (
    KNOWN_MAGICS,
    decode_base64,
    decode_hex,
    maybe_decompress,
    printable_ratio,
    utf16_text,
)

__all__ = ["extract_encoded_blobs", "extract_html_scripts", "extract_lnk_cmdline"]

_V = "1.0.0"
Out = Iterator[ChildCandidate | LimitEvent]
_B64 = re.compile(rb"[A-Za-z0-9+/]{200,16777216}={0,2}")
_HEX = re.compile(rb"(?:[0-9A-Fa-f]{2}){100,8388608}")
_PS_ENC = re.compile(
    rb"(?:powershell|pwsh)(?:\.exe)?[^\n]{0,200}?\s-e[a-z]{0,13}\s+[\"']?([A-Za-z0-9+/=]{16,65536})",
    re.IGNORECASE,
)
_ENC_CONTEXT = re.compile(
    rb"-e(?:n(?:c(?:o(?:d(?:e(?:d(?:c(?:o(?:m(?:m(?:a(?:n(?:d)?)?)?)?)?)?)?)?)?)?)?)?)?\s+[\"']?$",
    re.IGNORECASE,
)
_MAX_BLOBS = 64
_BLOB_OUT = 16 * 1024 * 1024
_WINDOW = 4 * 1024 * 1024


def extract_lnk_cmdline(inp: ExtractInput) -> Out:
    """``cmdline`` child (target + arguments) and appended data (LNK-005)."""
    try:
        lnk = inp.models.get(LNK)
    except ModelUnavailable:
        return
    target = lnk.target_path or lnk.env_target or lnk.relative_path or ""
    cmd = f"{target} {lnk.arguments or ''}".strip()
    if cmd:
        yield child(
            "lnk_cmdline",
            _V,
            LocationKind.LNK_FIELD,
            cmd.encode("utf-8", "backslashreplace"),
            name_raw="lnk.cmdline",
            synthetic_name=True,
            path="COMMAND_LINE",
            type_hint=FileType.CMDLINE,
            budget=inp.budget,
        )
    if inp.data.size - lnk.structure_size > 0:
        size = min(inp.data.size - lnk.structure_size, inp.limits.max_child_in_memory)
        yield child(
            "lnk_appended",  # record/name: appended data, not the command line (ANL-23)
            _V,
            LocationKind.TRAILING_DATA,
            inp.data.read(lnk.structure_size, size),
            offset=lnk.structure_size,
            budget=inp.budget,
        )


def extract_html_scripts(inp: ExtractInput) -> Out:
    """Inline ``<script>`` bodies as ``html_script`` children."""
    try:
        html = inp.models.get(HTML)
    except ModelUnavailable:
        return
    for i, (offset, text) in enumerate(html.scripts[: inp.limits.max_children_per_artifact]):
        yield child(
            "html_scripts",
            _V,
            LocationKind.HTML_ELEMENT,
            text.encode("utf-8", "backslashreplace"),
            name_raw=f"script{i}.js",
            synthetic_name=True,
            offset=offset,
            type_hint=FileType.HTML_SCRIPT,
            budget=inp.budget,
        )


def _decode_blob(
    raw: bytes, kind: str, inp: ExtractInput, context: bytes
) -> tuple[bytes, tuple[str, ...], FileType | None] | None:
    data = (
        decode_base64(raw, inp.budget, _BLOB_OUT)
        if kind == "base64"
        else decode_hex(raw, inp.budget, _BLOB_OUT)
    )
    if not data:
        return None
    chain: tuple[str, ...] = (kind,)
    unpacked = maybe_decompress(data, inp.budget, _BLOB_OUT)
    if unpacked is not None:
        data, step = unpacked
        chain += (step,)
    text = utf16_text(data)
    if text is not None:
        hint = FileType.PS1 if kind == "base64" and _ENC_CONTEXT.search(context) else None
        return text.encode("utf-8", "backslashreplace"), (*chain, "utf16le"), hint
    if any(data.startswith(m) for m in KNOWN_MAGICS) or (
        len(data) >= 32 and printable_ratio(data) > 0.9
    ):
        return data, chain, None
    return None


def extract_encoded_blobs(inp: ExtractInput) -> Out:  # noqa: C901 - two bounded passes
    """Decode long base64/hex runs (GEN-016/017, SCR-002/010, HTM-002)."""
    try:
        view = inp.models.get(TEXT)
    except ModelUnavailable:
        return
    source = view.text.encode("utf-8", "surrogatepass") if view.text else b""
    emitted = 0
    seen: set[int] = set()
    for m in _PS_ENC.finditer(source[: 64 * 1024 * 1024]):
        if emitted >= _MAX_BLOBS:
            return
        data = decode_base64(m.group(1), inp.budget, _BLOB_OUT)
        text = utf16_text(data) if data else None
        if text is None:
            continue
        emitted += 1
        seen.add(m.start(1))
        yield child(
            "encoded_blobs",
            _V,
            LocationKind.DECODED_BLOB,
            text.encode("utf-8", "backslashreplace"),
            offset=m.start(1),
            length=len(m.group(1)),
            decode_chain=("base64", "utf16le"),
            type_hint=FileType.PS1,
        )
    for pos in range(0, len(source), _WINDOW):
        window = source[pos : pos + _WINDOW + 4096]
        for kind, pattern in (("base64", _B64), ("hex", _HEX)):
            for m in pattern.finditer(window):
                if m.start() >= _WINDOW or emitted >= _MAX_BLOBS:
                    break
                if pos + m.start() in seen:
                    continue
                inp.budget.check()
                try:
                    decoded = _decode_blob(
                        m.group(), kind, inp, window[max(0, m.start() - 48) : m.start()]
                    )
                except BudgetExceeded as exc:
                    yield limit_event(exc, detail=f"{kind} blob")
                    continue
                if decoded is None:
                    continue
                data, chain, hint = decoded
                emitted += 1
                yield child(
                    "encoded_blobs",
                    _V,
                    LocationKind.DECODED_BLOB,
                    data,
                    offset=pos + m.start(),
                    length=len(m.group()),
                    decode_chain=chain,
                    type_hint=hint,
                )


_TEXTY = (
    GROUPS["script_group"]
    | GROUPS["markup"]
    | {FileType.TEXT, FileType.HTA, FileType.VBA_SOURCE, FileType.EML}
)
register_extractor("lnk_cmdline", _V, (FileType.LNK,), extract_lnk_cmdline)
register_extractor(
    "html_scripts", _V, (FileType.HTML, FileType.SVG, FileType.HTA), extract_html_scripts
)
register_extractor("encoded_blobs", _V, _TEXTY, extract_encoded_blobs)
