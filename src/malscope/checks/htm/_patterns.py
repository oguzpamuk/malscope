"""Pre-compiled, bounded patterns of the HTM family (catalog 8.14)."""

from __future__ import annotations

import re
from typing import Final

_I: Final = re.IGNORECASE


def _compile(**patterns: str) -> dict[str, re.Pattern[str]]:
    return {pid: re.compile(p, _I) for pid, p in patterns.items()}


# HTM-001 smuggling: (a) blob creation, (b) download trigger, (c) large data.
BLOB_CREATE: Final = _compile(
    HTM_SMG_BLOB=r"new\s+Blob\s*\(",
    HTM_SMG_FILE=r"new\s+File\s*\(\s*\[",
    HTM_SMG_U8=r"(?:Uint8Array|ArrayBuffer)[^\n]{0,400}charCodeAt|charCodeAt[^\n]{0,400}(?:Uint8Array|ArrayBuffer)",
)
DOWNLOAD_TRIGGER: Final = _compile(
    HTM_SMG_OBJURL=r"URL\.createObjectURL\s*\(",
    HTM_SMG_DLATTR=r"\.download\s*=",
    HTM_SMG_MSSAVE=r"msSaveOrOpenBlob|msSaveBlob",
    HTM_SMG_CLICK=r"\.click\(\s*\)",
    # ``[^<>]``: an attempt stops at the next tag start, so ``<a <a <a …`` is O(n) (BUG-06).
    HTM_SMG_A_DOWNLOAD=r"<a\b[^<>]{0,1000}\bdownload\s*=",
)
DOWNLOAD_NAME: Final = re.compile(
    r"""(?:\.download\s*=\s*|\bdownload\s*=\s*)["']([^"'\n]{1,260})["']""", _I
)
#: >= 10 KB literal of base64/hex/escaped bytes (bounded, single char class).
LARGE_LITERAL: Final = re.compile(r"[A-Za-z0-9+/=%\\x,]{10240,8388608}")
ATOB_LARGE: Final = re.compile(r"atob\(\s*[\"'`][A-Za-z0-9+/=]{10240,8388608}", _I)

# HTM-002 decode hints.
B64_LITERAL: Final = re.compile(r"[A-Za-z0-9+/]{10240,8388608}={0,2}")
HEX_LITERAL: Final = re.compile(r"(?:[0-9A-Fa-f]{2}){5120,4194304}")
DATA_URI: Final = re.compile(r"data:(?!image/)[a-z0-9.+/-]{1,64};base64,", _I)
AES_HINTS: Final = _compile(
    HTM_AES_CRYPTOJS=r"CryptoJS\.AES\.decrypt",
    HTM_AES_SUBTLE=r"crypto\.subtle\.decrypt",
)
XOR_KEY: Final = re.compile(r"\^\s*(?:0x[0-9a-f]{1,2}|\d{1,3})\b", _I)

# HTM-003 ClickFix.
CLIPBOARD: Final = _compile(
    HTM_CF_WRITETEXT=r"navigator\.clipboard\.writeText\s*\(",
    HTM_CF_EXECCOPY=r"document\.execCommand\(\s*['\"]copy",
    HTM_CF_SETDATA=r"clipboardData\.setData\s*\(",
)
CLIP_COMMAND: Final = re.compile(
    r"powershell|pwsh|mshta|cmd(?:\.exe)?\s*/c|curl\s[^\n]{0,500}\|\s*(?:ba)?sh|osascript|"
    r"conhost|msiexec|rundll32|certutil|bitsadmin|\biex\b|Invoke-",
    _I,
)
CLIP_INSTRUCTION: Final = _compile(
    HTM_CF_WINR=(
        r"Win(?:dows)?\s*\+\s*R|Windows\s+tuşu\s*\+\s*R|press\s+(?:and\s+hold\s+)?(?:the\s+)?"
        r"Windows\s+key"
    ),
    HTM_CF_CTRLV=r"Ctrl\s*\+\s*V",
    HTM_CF_VERIFY=r"(?:verify|doğrula)\w{0,10}\s+(?:you\s+are\s+|that\s+you\s+are\s+)?(?:human|robot|insan)",
    HTM_CF_EXPLORER=r"File Explorer[^\n]{0,200}address bar|Dosya Gezgini[^\n]{0,200}adres çubuğu",
)

# HTM-004 credential form.
PASSWORD_INPUT: Final = re.compile(r"<input\b[^>]{0,1000}\btype\s*=\s*[\"']?password", _I)
FORM_EXTERNAL: Final = re.compile(
    r"<form\b[^>]{0,1000}\baction\s*=\s*[\"']?https?://[^\"'\s>]{1,2048}", _I
)
JS_POST: Final = re.compile(r"\bfetch\s*\(|XMLHttpRequest|\$\.(?:ajax|post)\s*\(", _I)
TELEGRAM: Final = re.compile(r"api\.telegram\.org/bot", _I)
BRAND: Final = re.compile(
    r"Microsoft|Office 365|Outlook|OneDrive|SharePoint|DocuSign|Adobe|Dropbox|WeTransfer|"
    r"PayPal|DHL|\bbank\b",
    _I,
)
EXT_IMG: Final = re.compile(r"<img\b[^>]{0,1000}\bsrc\s*=\s*[\"']?https?://", _I)

# HTM-005 target e-mail.
EMAIL: Final = re.compile(r"[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,24}")
URL_EMAIL_PARAM: Final = re.compile(
    r"(?:#|[?&](?:email|e|u)=)(?P<val>[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,24}|"
    r"[A-Za-z0-9+/=]{12,512})",
    _I,
)
JS_EMAIL_FILL: Final = re.compile(r"\.value\s*=\s*['\"][^'\"\n]{0,100}@[^'\"\n]{1,200}['\"]", _I)
JS_EMAIL_LOCATION: Final = re.compile(
    r"['\"][A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,24}['\"][^\n]{0,300}window\.location|"
    r"window\.location[^\n]{0,300}['\"][A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,24}",
    _I,
)

# HTM-006 redirects.
REDIRECTS: Final = _compile(
    HTM_RED_META=r"<meta\b[^>]{0,1000}http-equiv\s*=\s*[\"']?refresh[^>]{0,1000}url\s*=\s*[^\"'>\s]{1,2048}",
    # Value ends at its closing quote / tag boundary, not at the next ``;`` (ANL-23).
    HTM_RED_LOCATION=(
        r"(?:window|document|top|self)\.location(?:\.href)?\s*=\s*"
        r"(?:\"[^\"\n]{0,2048}\"|'[^'\n]{0,2048}'|[^;\n\"'<>]{1,2048})"
    ),
    HTM_RED_REPLACE=r"location\.(?:replace|assign)\s*\([^)\n]{1,2048}",
)
HIDDEN_IFRAME: Final = re.compile(
    r"<iframe\b[^>]{0,2000}src\s*=\s*[\"']?https?://[^>]{0,2000}>", _I
)
HIDDEN_STYLE: Final = re.compile(
    r"width\s*=\s*[\"']?0\b|height\s*=\s*[\"']?0\b|display:\s*none|visibility:\s*hidden", _I
)
URL: Final = re.compile(r"https?://[^\s\"'<>`)]{3,2048}", _I)
IP_URL: Final = re.compile(r"https?://\d{1,3}(?:\.\d{1,3}){3}(?:[:/]|$)", _I)
RISKY_HOST: Final = re.compile(
    r"ngrok\.io|ngrok-free\.app|trycloudflare\.com|serveo\.net|localhost\.run|loca\.lt|"
    r"duckdns\.org|no-ip\.|ddns\.net|hopto\.org|zapto\.org|sytes\.net|myftp\.biz|portmap\.io|"
    r"playit\.gg|pastebin\.com/raw|paste\.ee|rentry\.co|raw\.githubusercontent\.com|"
    r"gist\.githubusercontent\.com|cdn\.discordapp\.com/attachments|transfer\.sh|temp\.sh|"
    r"file\.io|\.workers\.dev|\.pages\.dev|\.r2\.dev|ipfs\.io/ipfs|dweb\.link|"
    r"drive\.google\.com/uc|docs\.google\.com/uc|firebasestorage\.googleapis\.com",
    _I,
)

# HTM-007 obfuscation / anti-analysis classes.
OBF_CLASSES: Final = {
    "a": _compile(
        HTM_OBF_EVAL_ATOB=r"eval\(\s*atob\(",
        HTM_OBF_WRITE_DECODE=r"document\.write\(\s*(?:unescape|atob|decodeURIComponent)\(",
    ),
    "b": _compile(HTM_OBF_PACKER=r"eval\(function\(p,a,c,k,e,[dr]\)"),
    "c": _compile(
        HTM_ANTI_DEVTOOLS=r"outerWidth\s*-\s*innerWidth\s*>\s*\d{1,5}",
        HTM_ANTI_F12=r"keyCode\s*===?\s*123",
        HTM_ANTI_CTXMENU=r"contextmenu[^\n]{0,300}preventDefault",
        HTM_ANTI_DEBUG_INTERVAL=r"setInterval\([^\n]{0,300}debugger",
    ),
    "d": _compile(
        HTM_OBF_JSOBF=r"\b_0x[a-f0-9]{4,6}\b[^\n]{0,2000}push\(\s*\w{1,64}\[\s*['\"]shift['\"]\s*\]",
        HTM_OBF_JSFUCK=r"[\[\]()!+]{50,100000}",
    ),
}
DEBUGGER: Final = re.compile(r"\bdebugger\s*;")

# HTM-008 SVG active content.
SVG_ACTIVE: Final = _compile(
    HTM_SVG_SCRIPT=r"<script\b[^>]{0,500}>?",
    HTM_SVG_HANDLER=r"\bon(?:load|error|click|mouseover|begin|end)\s*=\s*[^>]{0,200}",
    HTM_SVG_FOREIGN=r"<foreignObject\b",
    HTM_SVG_JS_HREF=r"(?:xlink:)?href\s*=\s*[\"']?(?:javascript:|data:text/html)",
    HTM_SVG_USE_REMOTE=r"<use\b[^>]{0,1000}href\s*=\s*[\"']?https?://",
    HTM_SVG_A_LOCATION=r"<a\b[^<>]{0,1000}href[^\n]{0,500}window\.location",
)
SVG_ESCALATE: Final = re.compile(
    r"window\.location|location\.(?:replace|assign)|\batob\s*\(|new\s+Blob\s*\(", _I
)

# HTM-009 executable download links.
EXEC_LINK: Final = re.compile(
    r"\.(?:exe|scr|msi|js|jse|vbs|vbe|hta|lnk|iso|img|vhdx?|zip|rar|7z|bat|cmd|ps1|one|msix|appx)"
    r"(?:[?#]|$)",
    _I,
)
