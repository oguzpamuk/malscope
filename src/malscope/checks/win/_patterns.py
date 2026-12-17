"""Pre-compiled, bounded patterns of the WIN family (catalog 8.15).

INI-style shortcut keys are matched line by line (``^key=value$``) on the
TEXT view; XML locations are matched as bounded element contents. No INI/XML
parser runs inside the checks (ADR-14); interpolation never happens.
"""

from __future__ import annotations

import re
from typing import Final

_IM: Final = re.IGNORECASE | re.MULTILINE


def ini_key(name: str) -> re.Pattern[str]:
    """``^name=value`` line pattern (value up to 4096 chars)."""
    return re.compile(
        rf"^[ \t]{{0,16}}{name}[ \t]{{0,16}}=[ \t]{{0,16}}(?P<v>[^\r\n]{{0,4096}})", _IM
    )


SECTION: Final = re.compile(r"^[ \t]{0,16}\[(?P<s>[^\]\r\n]{1,64})\]", _IM)
URL_KEY: Final = ini_key("URL")
WORKDIR_KEY: Final = ini_key("WorkingDirectory")
SHOWCMD_KEY: Final = ini_key("ShowCommand")
ICONFILE_KEY: Final = ini_key("IconFile")
DANGEROUS_SCHEME: Final = re.compile(
    r"^(?:file:|\\\\|search-ms:|search:|ms-[a-z0-9-]{1,40}:)", re.I
)

LIB_LOCATIONS: Final = re.compile(
    r"<(?P<tag>url|simpleLocation|searchConnectorDescription)\b[^>]{0,500}>(?P<v>[^<]{1,4096})",
    re.IGNORECASE,
)
REMOTE_LOCATION: Final = re.compile(r"^\s*(?:\\\\|https?://)|DavWWWRoot|@SSL", re.IGNORECASE)

MSC_ROOT: Final = re.compile(r"<MMC_ConsoleFile\b", re.IGNORECASE)
MSC_STRINGTABLE: Final = re.compile(
    r"<StringTable\b[^>]{0,200}>(?P<body>.{0,4194304}?)</StringTable>", re.I | re.S
)
MSC_SCRIPT: Final = {
    "WIN_MSC_SCRIPT_TAG": re.compile(r"<script\b|&lt;script\b", re.I),
    "WIN_MSC_JS_URI": re.compile(r"javascript:", re.I),
    "WIN_MSC_VBS_URI": re.compile(r"vbscript:", re.I),
    "WIN_MSC_ACTIVEX": re.compile(r"ActiveXObject", re.I),
    "WIN_MSC_MMC20": re.compile(r"MMC20\.Application", re.I),
    "WIN_MSC_SHELLCMD": re.compile(r"ExecuteShellCommand", re.I),
    "WIN_MSC_ACTIVEVIEW": re.compile(r"Document\.ActiveView", re.I),
}
GRIMRESOURCE: Final = re.compile(r"res://apds\.dll/redirect\.html", re.I)
