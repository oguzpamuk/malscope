"""Pre-compiled, bounded patterns and constants of the OFF family (catalog 8.7)."""

from __future__ import annotations

import re
from typing import Final

_I: Final = re.IGNORECASE
_IM: Final = re.IGNORECASE | re.MULTILINE


def _compile(flags: int, **patterns: str) -> dict[str, re.Pattern[str]]:
    return {pid: re.compile(p, flags) for pid, p in patterns.items()}


# OFF-002 auto-exec triggers (multi-line).
AUTOEXEC: Final = re.compile(
    r"^[ \t]{0,40}(?:Private\s+|Public\s+)?Sub\s+(?P<name>AutoOpen|Auto_Open|AutoExec|AutoNew|"
    r"AutoClose|Auto_Close|AutoExit|Document_Open|Document_Close|Document_New|"
    r"Document_BeforeClose|Workbook_Open|Workbook_Activate|Workbook_BeforeClose|"
    r"Presentation_Open|App_\w{1,64}|\w{1,64}_Layout|\w{1,64}_Painted|\w{1,64}_GotFocus|"
    r"\w{1,64}_Change|\w{1,64}_Click|\w{1,64}_MouseMove|InkPicture\d{0,4}_Painted|"
    r"Frame\d{0,4}_Layout|MultiPage\d{0,4}_Layout)\b",
    _IM,
)
#: OFF-015 escalation: ActiveX-driven auto-exec events.
ACTIVEX_EVENTS: Final = re.compile(
    r"^[ \t]{0,40}(?:Private\s+|Public\s+)?Sub\s+\w{1,64}_(?:Layout|Painted)\b", _IM
)

# OFF-003 command execution.
CMD_EXEC: Final = _compile(
    _I,
    OFF_CMD_SHELL=r"\bShell\s*\(?",
    OFF_CMD_WSHSHELL=r"WScript\.Shell",
    OFF_CMD_RUN=r"\.Run\b",
    OFF_CMD_EXEC=r"\.Exec\b",
    OFF_CMD_SHELLEXECUTE=r"ShellExecute",
    OFF_CMD_SHELLAPP=r"Shell\.Application",
    OFF_CMD_WMI_CREATE=r"Win32_Process[^\n]{0,300}Create",
    OFF_CMD_MMC20=r"CreateObject\(\s*\"MMC20\.Application",
    OFF_CMD_MACSCRIPT=r"\bMacScript\b",
    OFF_CMD_APPLESCRIPT=r"\bAppleScriptTask\b",
)

# OFF-004 download / network / file write.
DOWNLOAD: Final = _compile(
    _I,
    OFF_DL_URLDOWNLOAD=r"URLDownloadToFile",
    OFF_DL_MSXML=r"MSXML2\.(?:Server)?XMLHTTP",
    OFF_DL_WINHTTP=r"WinHttp\.WinHttpRequest",
    OFF_DL_MSXMLHTTP=r"Microsoft\.XMLHTTP",
    OFF_DL_IE=r"InternetExplorer\.Application",
    OFF_DL_ADODB_SAVE=r"ADODB\.Stream[^\n]{0,500}SaveToFile|SaveToFile[^\n]{0,500}ADODB\.Stream",
    OFF_DL_RESPONSEBODY=r"\.responseBody\b",
    OFF_DL_OPEN_WRITE=r"\bOpen\s[^\n]{1,300}\sFor\s+(?:Binary|Output)\s+As\b",
    OFF_DL_PUT=r"\bPut\s+#",
)

# OFF-005 Declare statements.
DECLARE: Final = re.compile(
    r"Declare\s+(?:PtrSafe\s+)?(?:Function|Sub)\s+(?P<name>\w{1,64})\s+Lib\s+\""
    r"(?P<lib>kernel32|ntdll|user32|advapi32)(?:\.dll)?\"(?:\s+Alias\s+\"(?P<alias>\w{1,64})\")?",
    _I,
)
API_ALLOC: Final = frozenset({"virtualalloc", "virtualallocex"})
API_COPY: Final = frozenset({"rtlmovememory", "writeprocessmemory"})
API_EXEC: Final = frozenset(
    {
        "createthread",
        "createremotethread",
        "enumsystemlocalesa",
        "enumsystemlocalesw",
        "enumwindows",
        "enumdateformatsa",
        "enumdateformatsw",
        "callwindowproca",
        "callwindowprocw",
        "enumchildwindows",
        "enumtimeformatsa",
        "enumfontsw",
        "enumfontsa",
        "createtimerqueuetimer",
        "enumresourcetypesa",
        "enumuilanguagesa",
    }
)

# OFF-006 obfuscation techniques.
OBF_CHR: Final = re.compile(r"\bChr[WB$]?\(\s*\d{1,5}\s*[-+*\\/^]?\s*\d{0,5}\s*\)", _I)
OBF_STRREVERSE: Final = re.compile(r"\bStrReverse\s*\(", _I)
OBF_REPLACE: Final = re.compile(r"\bReplace\s*\(", _I)
OBF_CALLBYNAME: Final = re.compile(r"\bCallByName\b", _I)
OBF_LONG_LITERAL: Final = re.compile(
    r"\"(?:[A-Za-z0-9+/=]{200,65536}|(?:[0-9A-Fa-f]{2}){100,32768})\""
)
OBF_ENVIRON: Final = re.compile(r"\bEnviron\$?\s*\(", _I)
OBF_HIDDEN_STORE: Final = re.compile(
    r"\.Caption\b|\.Tag\b|\.ControlTipText\b|ActiveDocument\.Variables|CustomDocumentProperties", _I
)
OBF_DIM: Final = re.compile(r"\b(?:Dim|Private|Public|Const|Set)\s+(?P<n>[A-Za-z_]\w{0,63})", _I)
OBF_RANDOM_NAME: Final = re.compile(r"[a-zA-Z]{15,64}")

# OFF-008 XLM.
XLM_FORMULA: Final = re.compile(
    r"(?:^|[=(,;+&\s])(?:EXEC|CALL|REGISTER|FORMULA|HALT)\s*\(|GET\.WORKSPACE\s*\(", _I
)
XLM_DANGEROUS: Final = re.compile(r"(?:^|[=(,;+&\s])(?:EXEC|CALL|REGISTER)\s*\(", _I)
XLM_AUTONAMES: Final = frozenset({"_xlnm.auto_open", "_xlnm.auto_close", "auto_open", "auto_close"})

# OFF-010 dangerous schemes.
DANGEROUS_SCHEME: Final = re.compile(r"\b(?:mhtml:|ms-msdt:|search-ms:|ms-officecmd:)|!x-usc:", _I)
FOLLINA_OLE_HTML: Final = re.compile(r"^https?://[^\s]{1,2048}\.html?!", _I)

# OFF-012 DDE.
DDE_FIELD: Final = re.compile(r"^\s*DDE(?:AUTO)?\b", _I)
DDE_FORMULA: Final = re.compile(r"(?:^|=)\s*\w{1,64}\|'[^']{0,1024}'!", _I)

# OFF-014 Equation Editor.
EQUATION_CLSIDS: Final = frozenset(
    {"{0002ce02-0000-0000-c000-000000000046}", "{0002ce03-0000-0000-c000-000000000046}"}
)
EQUATION_PROGID: Final = re.compile(r"^Equation(?:\.[23])?$", _I)
EQUATION_STREAM: Final = "equation native"

# OFF-015 ActiveX.
ACTIVEX_PART: Final = re.compile(r"(?:^|/)activeX/activeX\d{0,6}\.(?:xml|bin)$", _I)
ACTIVEX_CLSIDS: Final = {
    "{13de4a42-8d21-4c8e-bf9c-8f69cb068fca}": "InkPicture",
    "{6e182020-f460-11ce-9bcd-00aa00608e01}": "Frame",
    "{46e31370-3f7a-11ce-bed6-00aa00611080}": "MultiPage",
    "{8856f961-340a-11d0-a96b-00c04fd705a2}": "WebBrowser",
    "{eab22ac3-30c1-11cf-a7eb-0000c05bae0b}": "Shell.Explorer",
}

# OFF-018 persistence.
PERSISTENCE: Final = _compile(
    _I,
    OFF_PER_REGWRITE=r"\.?RegWrite\b",
    OFF_PER_STARTUP=r"Environ\$?\(\s*\"APPDATA\"\s*\)[^\n]{0,300}Startup",
    OFF_PER_SCHEDULE=r"Schedule\.Service",
    OFF_PER_SCHTASKS=r"\bschtasks\b",
    OFF_PER_NORMAL_DOTM=r"Normal\.dotm",
    OFF_PER_XLSTART=r"\bXLSTART\b",
    OFF_PER_ACCESSVBOM=r"Security\\\\?AccessVBOM|AccessVBOM",
)

# OFF-020 lure.
LURE: Final = _compile(
    _I,
    OFF_LURE_ENABLE=r"enable\s+(?:editing|content|macros)",
    OFF_LURE_TR_CONTENT=r"içeriği\s+etkinleştir",
    OFF_LURE_TR_EDITING=r"düzenlemeyi\s+etkinleştir",
    OFF_LURE_CREATED=r"this document (?:was|is) (?:created|protected)",
    OFF_LURE_PROTECTED=(
        r"(?:protected|encrypted) (?:by|with) (?:DocuSign|Microsoft Office 365|Norton)"
    ),
)
USER_FIELDS: Final = frozenset(
    {"creator", "lastmodifiedby", "author", "last_saved_by", "lastauthor"}
)
