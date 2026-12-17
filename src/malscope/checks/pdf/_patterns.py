"""Pre-compiled, bounded patterns and constants of the PDF family (catalog 8.9)."""

from __future__ import annotations

import re
from typing import Final

_I: Final = re.IGNORECASE

JS_SUSPICIOUS: Final = re.compile(r"\beval\s*\(|\bunescape\s*\(|String\.fromCharCode\s*\(", _I)
JS_LONG_STRING: Final = re.compile(r"[\"'][^\"'\n]{10240,8388608}[\"']")
ACTIVE_OPEN_TYPES: Final = frozenset(
    {"javascript", "launch", "uri", "submitform", "gotor", "gotoe"}
)

LAUNCH_F: Final = re.compile(
    r"/F\s*\((?P<v>[^)]{0,2048})\)|/F\s*<<[^>]{0,2048}?/F\s*\((?P<w>[^)]{0,2048})\)"
)
LAUNCH_P: Final = re.compile(r"/P\s*\((?P<v>[^)]{0,4096})\)")
LAUNCH_CMD: Final = re.compile(r"\bcmd(?:\.exe)?\s*/c\b|powershell|pwsh", _I)

EXTERNAL_ACTIONS: Final = ("/URI", "/SubmitForm", "/GoToR", "/GoToE", "/ImportData")
RECT: Final = re.compile(
    r"/Rect\s*\[\s*(-?[\d.]{1,16})\s+(-?[\d.]{1,16})\s+(-?[\d.]{1,16})\s+(-?[\d.]{1,16})\s*\]"
)
MEDIABOX: Final = re.compile(
    r"/MediaBox\s*\[\s*(-?[\d.]{1,16})\s+(-?[\d.]{1,16})\s+(-?[\d.]{1,16})\s+(-?[\d.]{1,16})\s*\]"
)
SUBMIT_URL: Final = re.compile(
    r"/SubmitForm[^\n]{0,500}?/F\s*(?:<<[^>]{0,500}?)?\(\s*(?P<u>https?://[^)]{1,2048})\)", _I
)

RARE_FEATURES: Final = ("/XFA", "/RichMedia", "/JBIG2Decode", "/Flash", "/3D", "/Sound", "/Movie")
HEX_ESCAPE: Final = re.compile(r"#[0-9A-Fa-f]{2}")
SENSITIVE_NAMES: Final = frozenset(
    {"/JavaScript", "/JS", "/OpenAction", "/Launch", "/EmbeddedFile"}
)

KNOWN_PREFIX_MAGICS: Final = (
    (b"MZ", "pe"),
    (b"PK\x03\x04", "zip"),
    (b"<html", "html"),
    (b"<!doc", "html"),
)
PDFA_ATTACHMENTS: Final = frozenset({"factur-x.xml", "zugferd-invoice.xml", "xrechnung.xml"})

EXPLOIT_JS: Final = {
    "PDF_JS_UNESCAPE_U": re.compile(r"unescape\(\s*[\"']%u[0-9a-f]{4}", _I),
    "PDF_JS_0C0C": re.compile(r"%u0c0c%u0c0c", _I),
    "PDF_JS_NOP": re.compile(r"%u9090", _I),
    "PDF_JS_SPRAY_LOOP": re.compile(r"while\s*\(\s*\w{1,64}\.length\s*<\s*0x[0-9a-f]{5,8}", _I),
    "PDF_JS_PRINTF": re.compile(r"util\.printf\(\s*[\"']%45000", _I),
    "PDF_JS_COLLAB": re.compile(r"Collab\.(?:getIcon|collectEmailInfo)", _I),
    "PDF_JS_NEWPLAYER": re.compile(r"media\.newPlayer\(\s*null\s*\)", _I),
    "PDF_JS_EXPORT_LAUNCH": re.compile(
        r"this\.exportDataObject\([^\n]{0,500}nLaunch\s*:\s*[12]", _I
    ),
}
SET_TIMEOUT: Final = re.compile(r"app\.setTimeOut", _I)
EVAL: Final = re.compile(r"\beval\s*\(", _I)
