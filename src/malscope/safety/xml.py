"""Safe XML parsing factory (SEC-40, ADR-15, owner WP-2).

Policy (identical with and without ``defusedxml``):

* Any document with a DTD (``<!DOCTYPE``) or entity declaration is rejected
  with :class:`XmlRejected` - the caller records it (OFF ``xml_with_dtd``,
  XXE finding) and never resolves anything.
* With ``defusedxml`` installed it parses (``forbid_dtd/entities/external``).
  Without it, a pyexpat-driven builder installs handlers that raise on
  DOCTYPE, entity declarations and external entity references, so even an
  encoding trick that hides the DOCTYPE from the byte pre-scan is refused.
* Element nesting deeper than ``max_depth`` (256) and input larger than
  ``max_bytes`` are rejected (SEC-15).

This is the only module allowed to import ``xml.*`` (TID251 exemption,
SEC-ALLOW: ADR-15).
"""

from __future__ import annotations

import importlib.util
import re
import xml.etree.ElementTree as _ET  # noqa: TID251, N814  # SEC-ALLOW: ADR-15 (single safe factory)
import xml.parsers.expat as _expat  # noqa: TID251  # SEC-ALLOW: ADR-15
from typing import Any

__all__ = ["XmlElement", "XmlRejected", "has_dtd", "local_name", "safe_xml_fromstring"]

XmlElement = _ET.Element
_DTD = re.compile(rb"<!\s*(?:DOCTYPE|ENTITY)", re.IGNORECASE)
_MAX_BYTES = 64 * 1024 * 1024


class XmlRejected(ValueError):
    """The XML was refused (DTD/entities, depth, size or malformed); ``reason`` is sample-free."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def has_dtd(data: bytes) -> bool:
    """Return True if ``data`` (any of UTF-8/UTF-16) declares a DTD or entity."""
    head = data[: 1 << 20]
    if _DTD.search(head):
        return True
    for enc in ("utf-16-le", "utf-16-be"):
        if head[:2] in (b"\xff\xfe", b"\xfe\xff") or head[1:2] == b"\x00" or head[:1] == b"\x00":
            text = head.decode(enc, "ignore").encode("utf-8", "ignore")
            if _DTD.search(text):
                return True
    return False


def local_name(tag: str) -> str:
    """``{ns}name`` -> ``name``."""
    return tag.rsplit("}", 1)[-1]


def _defused_available() -> bool:
    return importlib.util.find_spec("defusedxml") is not None


def _check_depth(root: XmlElement, max_depth: int) -> None:
    stack: list[tuple[XmlElement, int]] = [(root, 1)]
    while stack:
        el, depth = stack.pop()
        if depth > max_depth:
            raise XmlRejected("depth")
        stack.extend((child, depth + 1) for child in el)


def _parse_defused(data: bytes) -> XmlElement:
    import defusedxml.common as dexc
    import defusedxml.ElementTree as dET

    try:
        root: Any = dET.fromstring(
            data, forbid_dtd=True, forbid_entities=True, forbid_external=True
        )
    except _ET.ParseError as exc:
        raise XmlRejected("malformed") from exc
    except dexc.DTDForbidden as exc:
        raise XmlRejected("dtd") from exc
    except (dexc.EntitiesForbidden, dexc.ExternalReferenceForbidden) as exc:
        raise XmlRejected("entity") from exc
    except dexc.DefusedXmlException as exc:  # any other defusedxml refusal
        raise XmlRejected("forbidden") from exc
    except RecursionError as exc:
        raise XmlRejected("depth") from exc
    except (UnicodeError, ValueError) as exc:
        # CR-22: decoding / value errors are malformed input, not a DTD.
        raise XmlRejected("malformed") from exc
    if not isinstance(root, _ET.Element):
        raise XmlRejected("malformed")
    return root


def _parse_expat(data: bytes, max_depth: int) -> XmlElement:
    builder = _ET.TreeBuilder()
    parser = _expat.ParserCreate(namespace_separator="}")
    depth = 0

    def forbid(*_args: object) -> None:
        raise XmlRejected("dtd")

    def start(tag: str, attrs: dict[str, str]) -> None:
        nonlocal depth
        depth += 1
        if depth > max_depth:
            raise XmlRejected("depth")
        builder.start(_fix(tag), {_fix(k): v for k, v in attrs.items()})

    def end(tag: str) -> None:
        nonlocal depth
        depth -= 1
        builder.end(_fix(tag))

    parser.StartDoctypeDeclHandler = forbid
    parser.EntityDeclHandler = forbid
    parser.UnparsedEntityDeclHandler = forbid
    parser.ExternalEntityRefHandler = forbid  # type: ignore[assignment]
    parser.StartElementHandler = start
    parser.EndElementHandler = end
    parser.CharacterDataHandler = builder.data
    parser.SetParamEntityParsing(_expat.XML_PARAM_ENTITY_PARSING_NEVER)
    try:
        parser.Parse(data, True)
    except _expat.ExpatError as exc:
        raise XmlRejected("malformed") from exc
    return builder.close()


def _fix(tag: str) -> str:
    return "{" + tag if "}" in tag else tag


def safe_xml_fromstring(
    data: bytes,
    *,
    max_depth: int = 256,
    max_bytes: int = _MAX_BYTES,
    use_defusedxml: bool | None = None,
) -> XmlElement:
    """Parse sample XML safely and return the root element.

    Args:
        data: Raw XML bytes.
        max_depth: Maximum element nesting.
        max_bytes: Maximum input size.
        use_defusedxml: Force a backend (tests); ``None`` = auto.

    Raises:
        XmlRejected: DTD/entities present, too deep, too large or malformed.
    """
    if len(data) > max_bytes:
        raise XmlRejected("size")
    if has_dtd(data):
        raise XmlRejected("dtd")
    use = _defused_available() if use_defusedxml is None else use_defusedxml
    try:
        if use:
            root = _parse_defused(data)
            _check_depth(root, max_depth)
            return root
        return _parse_expat(data, max_depth)
    except RecursionError as exc:
        raise XmlRejected("depth") from exc
