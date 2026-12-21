r"""Pre-compiled, ReDoS-safe patterns of the SCR family (catalog 8.12).

Rules (SEC-16, catalog 7): only ``re``; every repetition that can span text is
bounded (``{n,m}``); no nested ambiguous quantifiers; ``.*`` from the catalog
is written as ``[^\\n]{0,N}`` so matches never cross lines. Pattern ids are
stable and appear in ``Evidence.pattern_id``.
"""

from __future__ import annotations

import re
from typing import Final

_I: Final = re.IGNORECASE
_IM: Final = re.IGNORECASE | re.MULTILINE


def _compile(flags: int, **patterns: str) -> dict[str, re.Pattern[str]]:
    return {pid: re.compile(p, flags) for pid, p in patterns.items()}


# --- SCR-001 encoded script (VBE/JSE) ---------------------------------------
ENCODED_START: Final = re.compile(r"#@~\^[A-Za-z0-9+/]{6}==")
ENCODED_END: Final = re.compile(r"==\^#~@")

# --- SCR-002 PowerShell -EncodedCommand ----------------------------------------
ENCODED_COMMAND: Final = re.compile(
    r"(?:powershell|pwsh)(?:\.exe)?[^\n]{0,200}?\s-(?:e|ec|en|enc|enco|encod|encode|encoded|"
    r"encodedc[a-z]{0,10})\s+(?P<b64>[A-Za-z0-9+/=]{16,65536})",
    _I,
)

# --- SCR-003 dynamic code execution ------------------------------------------
DYNAMIC_EXEC: Final = _compile(
    _I,
    SCR_DYN_PS_IEX=r"\bIEX\b",
    SCR_DYN_PS_INVOKE=r"\bInvoke-Expression\b",
    SCR_DYN_PS_GAL=r"&\s*\(\s*(?:gal|Get-Alias)\s+i\?x",
    SCR_DYN_PS_DOTVAR=r"\.\s*\(\s*\$\w{1,64}\s*\)",
    SCR_DYN_PS_SB=r"\[ScriptBlock\]::Create",
    SCR_DYN_PS_EXECCTX=r"\$ExecutionContext\.InvokeCommand\.(?:InvokeScript|NewScriptBlock)",
    SCR_DYN_VBS_EXECUTE=r"\bExecute(?:Global)?\b",
    SCR_DYN_VBS_EVAL=r"\bEval\s*\(",
    SCR_DYN_JS_FUNC=r"\bnew\s+Function\s*\(",
    # String argument only: ``setTimeout(function(){..})`` / ``setTimeout(fn, 5)`` is
    # not dynamic code (FP on every minified library once ``.js`` is honoured, ANL-03).
    SCR_DYN_JS_TIMEOUT=r"\b(?:setTimeout|setInterval)\s*\(\s*[\"'`]",
    SCR_DYN_JS_CTOR=r"\[\s*[\"']constructor[\"']\s*\]",
    SCR_DYN_PY_EXEC=r"\bexec\s*\(",
    SCR_DYN_PY_COMPILE=r"\bcompile\([^\n]{0,300}['\"]exec['\"]\s*\)",
)
#: ``eval(`` is shared by VBS/JS/Python; kept separate to avoid double counting.
DYNAMIC_EVAL: Final = re.compile(r"\beval\s*\(", _I)
DYNAMIC_SOURCE: Final = re.compile(
    r"DownloadString|DownloadData|FromBase64String|\batob\s*\(|\bunescape\s*\(|responseText|"
    r"b64decode|base64_decode",
    _I,
)

# --- SCR-004 download cradle ---------------------------------------------------
DOWNLOAD: Final = _compile(
    _I,
    SCR_DL_WEBCLIENT=r"Net\.WebClient",
    SCR_DL_DOWNLOAD=r"\.Download(?:String|File|Data)(?:Async)?\s*\(",
    SCR_DL_IWR=r"\bInvoke-WebRequest\b|\biwr\s",
    SCR_DL_IRM=r"\bInvoke-RestMethod\b|\birm\s",
    SCR_DL_BITS=r"\bStart-BitsTransfer\b",
    SCR_DL_HTTPCLIENT=r"System\.Net\.Http\.HttpClient",
    SCR_DL_WEBREQUEST=r"\[System\.Net\.WebRequest\]::Create",
    SCR_DL_XMLHTTP=r"MSXML2\.(?:Server)?XMLHTTP|Microsoft\.XMLHTTP",
    SCR_DL_WINHTTP=r"WinHttp\.WinHttpRequest",
    SCR_DL_ADODB=r"ADODB\.Stream",
    SCR_DL_CURL=r"\bcurl(?:\.exe)?\s[^\n]{0,300}?(?:\s-o\b|\s-O\b|--output|>)",
    SCR_DL_WGET=r"\bwget\s",
    SCR_DL_CERTUTIL=r"certutil[^\n]{0,200}-urlcache",
    SCR_DL_BITSADMIN=r"bitsadmin[^\n]{0,200}/transfer",
    SCR_DL_PY_URLLIB=r"urllib\.request\.urlopen",
    SCR_DL_PY_REQUESTS=r"\brequests\.get\s*\(",
)
#: ``XMLHttpRequest`` only counts in a WSH context (``ActiveXObject`` present).
XHR: Final = re.compile(r"\bXMLHttpRequest\b", _I)
ACTIVEX: Final = re.compile(r"ActiveXObject", _I)
URL: Final = re.compile(r"\b(?:https?|ftp)://[^\s\"'<>`|)]{3,2048}", _I)

# --- SCR-005 download + execute in one expression ----------------------------
DOWNLOAD_EXECUTE: Final = _compile(
    _I,
    SCR_DLX_IEX_WEBCLIENT=(
        r"(?:IEX|Invoke-Expression)\s*\(?\s*(?:\(\s*)?(?:New-Object\s+(?:System\.)?Net\.WebClient|"
        r"\[System\.Net\.WebClient\]::new\(\))\s*\)?\s*\.DownloadString"
    ),
    SCR_DLX_IWR_PIPE=(
        r"(?:\biwr|Invoke-WebRequest|\birm|Invoke-RestMethod)\s+[^|\n]{1,300}\|\s*"
        r"(?:iex|Invoke-Expression)\b"
    ),
    SCR_DLX_CURL_SH=r"(?:\bcurl|\bwget)\s+[^|\n]{1,300}\|\s*(?:ba|z)?sh\b",
    SCR_DLX_MSHTA=r"\bmshta(?:\.exe)?\s+[\"']?https?://",
    SCR_DLX_REGSVR32=r"regsvr32[^\n]{0,200}/i:\s*[\"']?https?://[^\n]{0,300}scrobj\.dll",
    SCR_DLX_MSIEXEC=r"msiexec[^\n]{0,200}/[iq][^\n]{0,200}https?://",
)
#: (g) VBS/JS function body: download object + save/response + execute.
FUNC_SPLIT: Final = re.compile(
    r"^[ \t]{0,40}(?:(?:Private|Public)\s+)?(?:Sub|Function)\s+\w{1,64}|\bfunction\b", _IM
)
DLX_G_FETCH: Final = re.compile(r"XMLHTTP|WinHttp\.WinHttpRequest", _I)
DLX_G_SAVE: Final = re.compile(r"\.responseBody|SaveToFile", _I)
DLX_G_RUN: Final = re.compile(r"\.Run\b|ShellExecute|\.Exec\b", _I)

#: Hidden process start (SCR-004 escalation). Anchors are found first (bounded
#: count) and each tail is matched at its anchor only, so padding cannot make
#: the scan quadratic. ``start``/``cmd start`` are not anchors (npm start, prose).
HIDDEN_ANCHOR: Final = re.compile(
    r"\b(?:Start-Process|saps)\b|\.Run\b|\bCreateNoWindow\b|\b(?:Process)?WindowStyle\b", _I
)
#: PowerShell: ``-Wi[ndowStyle] Hidden`` / ``:Hidden`` / ``'Hidden'`` / ``1`` on the same line.
HIDDEN_PS_TAIL: Final = re.compile(
    r"(?:Start-Process|saps)\b[^\r\n;|]{0,300}?-Wi(?:n(?:d(?:o(?:w(?:S(?:t(?:y(?:le?)?)?)?)?)?)?)?)?"
    r"(?:\s+|\s*:\s*)['\"]?(?:H(?:i(?:d(?:d(?:en?)?)?)?)?|1)\b",
    _I,
)
#: WSH ``.Run cmd, 0`` / ``.Run(cmd, vbHide`` - the SECOND argument is the window style.
HIDDEN_WSH_TAIL: Final = re.compile(
    r"\.Run\s*\(?\s*(?:\"[^\"\r\n]{0,300}\"|'[^'\r\n]{0,300}'|[^,()\r\n]{1,300})"
    r"\s*,\s*(?:0|vbHide)\s*(?:,|\)|$)",
    _I | re.MULTILINE,
)
#: .NET ``CreateNoWindow = $true`` / ``WindowStyle = 'Hidden'`` /
#: ``[...ProcessWindowStyle]::Hidden``.
HIDDEN_NET_TAIL: Final = re.compile(
    r"CreateNoWindow\s*=\s*\$?true\b|WindowStyle\s*=\s*[^\r\n;]{0,60}?Hidden\b"
    r"|ProcessWindowStyle\]::Hidden\b",
    _I,
)
#: A hidden launch of the system installer is a managed deployment, not a dropper.
HIDDEN_INSTALLER: Final = re.compile(r"\bmsiexec(?:\.exe)?\b", _I)
WSH_CONTEXT: Final = re.compile(r"WScript\.Shell|CreateObject|ActiveXObject|WshShell", _I)

# --- SCR-006 LOLBin / proxy execution ----------------------------------------
LOLBIN_EXEC: Final = _compile(
    _I,
    SCR_LOL_MSHTA=r"mshta(?:\.exe)?\s+[\"']?(?:https?:|vbscript:|javascript:)",
    SCR_LOL_RUNDLL32=r"rundll32(?:\.exe)?\s+[^,\s]{1,260},\s*\w{1,64}",
    SCR_LOL_REGSVR32=r"regsvr32(?:\.exe)?\s[^\n]{0,200}?/i:\s*[\"']?https?",
    SCR_LOL_CERTUTIL=r"certutil(?:\.exe)?\s[^\n]{0,200}?-(?:urlcache|decode|decodehex)",
    SCR_LOL_BITSADMIN=r"bitsadmin(?:\.exe)?\s+/transfer",
    SCR_LOL_MSIEXEC=r"msiexec(?:\.exe)?\s[^\n]{0,200}?/(?:i|q)[^\n]{0,200}?https?://",
    SCR_LOL_CMD=r"\bcmd(?:\.exe)?\s+/[ck]\s",
    SCR_LOL_WMIC=r"wmic\s[^\n]{0,200}process\s+call\s+create",
    SCR_LOL_CONHOST=r"conhost(?:\.exe)?\s+--headless",
    SCR_LOL_FORFILES=r"forfiles\s[^\n]{0,200}?/c\s",
    SCR_LOL_INSTALLUTIL=r"installutil(?:\.exe)?\s",
    SCR_LOL_MSBUILD=r"msbuild(?:\.exe)?\s+\S{1,260}\.(?:xml|csproj|proj)",
    SCR_LOL_CMSTP=r"cmstp(?:\.exe)?\s+/s",
    SCR_LOL_ODBCCONF=r"odbcconf\s[^\n]{0,200}?/a\s*\{regsvr",
    SCR_LOL_WSH_RUN=(
        r"WScript\.Shell[^\n]{0,300}\.Run\s*\(?\s*[\"'](?:cmd|powershell|mshta|rundll32|"
        r"regsvr32|wscript|cscript|msiexec|certutil|conhost)"
    ),
    SCR_LOL_START_PROCESS=(
        r"Start-Process\s+(?:-FilePath\s+)?[\"']?(?:cmd|powershell|mshta|rundll32)"
    ),
    SCR_LOL_SUBPROCESS=r"subprocess\.(?:Popen|call|run)\(\s*\[?\s*[\"'](?:cmd|powershell)",
    SCR_LOL_OS_SYSTEM=r"\bos\.system\s*\(",
)
LOLBIN_ESCALATE: Final = re.compile(
    r"https?://|\bcmd(?:\.exe)?\s+/[ck]\s+[\"']?(?:powershell|pwsh|mshta|wscript|cscript)|"
    r"mshta(?:\.exe)?\s+[\"']?vbscript:",
    _I,
)

# --- SCR-007 hidden / bypass PowerShell launch flags -------------------------
PS_LAUNCH: Final = re.compile(r"\b(?:powershell|pwsh)(?:\.exe)?\b[^\n]{0,2000}", _I)
PS_FLAGS: Final = _compile(
    _I,
    SCR_PSF_HIDDEN=r"\s[-/]w[a-z]{0,10}\s+[\"']?(?:h[a-z]{0,5}|1)\b",
    SCR_PSF_EP=r"\s[-/]ep?\s+[\"']?(?:bypass|unrestricted)\b",
    SCR_PSF_EXECPOL=r"\s[-/]ex[a-z]{0,14}\s+[\"']?(?:bypass|unrestricted)\b",
    SCR_PSF_NOP=r"\s[-/]nop[a-z]{0,4}\b",
    SCR_PSF_NONI=r"\s[-/]noni[a-z]{0,7}\b",
    SCR_PSF_STA=r"\s[-/]sta\b",
    SCR_PSF_CMDBLOCK=r"\s[-/]c(?:ommand)?\s+[\"']?\s*&?\s*\{",
)

# --- SCR-008 AMSI / ETW / logging bypass strings -----------------------------
AMSI_ETW: Final = _compile(
    _I,
    SCR_AMSI_UTILS=r"AmsiUtils",
    SCR_AMSI_INITFAILED=r"amsiInitFailed",
    SCR_AMSI_CONTEXT=r"amsiContext",
    SCR_AMSI_SCANBUFFER=r"AmsiScanBuffer",
    SCR_AMSI_SMA=r"System\.Management\.Automation\.(?:AmsiUtils|ScriptBlock)",
    SCR_ETW_WRITE=r"EtwEventWrite",
    SCR_ETW_PSPROVIDER=r"PSEtwLogProvider",
    SCR_ETW_ENABLED=r"etwProvider[^\n]{0,300}m_enabled",
    SCR_LOG_GPCACHE=r"cachedGroupPolicySettings",
    SCR_LOG_SBL_OFF=r"EnableScriptBlockLogging[^\n]{0,100}\b0\b",
)
AMSI_DLL: Final = re.compile(r"amsi\.dll", _I)
AMSI_DLL_HELPER: Final = re.compile(r"VirtualProtect|GetProcAddress", _I)
SBL: Final = re.compile(r"ScriptBlockLogging", _I)
SBL_SET: Final = re.compile(r"SetValue", _I)

# --- SCR-009 reflection / inline C# ------------------------------------------
REFLECTION: Final = _compile(
    _I,
    SCR_REF_ASMLOAD=r"\[(?:System\.)?Reflection\.Assembly\]::Load(?:File|WithPartialName)?\s*\(",
    SCR_REF_APPDOMAIN=r"\[AppDomain\]::CurrentDomain\.Load\s*\(",
    SCR_REF_ADDTYPE=r"Add-Type\s+(?:-TypeDefinition|-MemberDefinition)",
    SCR_REF_DLLIMPORT=r"DllImport\(\s*[\"']kernel32",
    SCR_REF_MARSHAL=(
        r"\[System\.Runtime\.InteropServices\.Marshal\]::(?:Copy|GetDelegateForFunctionPointer)"
    ),
    SCR_REF_VALLOC=r"\bVirtualAlloc\b",
)
REFLECTION_SOURCE: Final = re.compile(
    r"FromBase64String|DownloadData|DownloadString|\.Content\b|ReadAllBytes", _I
)

# --- SCR-010 embedded blobs ----------------------------------------------------
B64_BLOB: Final = re.compile(r"[A-Za-z0-9+/]{200,8388608}={0,2}")
HEX_BLOB: Final = re.compile(r"(?:[0-9A-Fa-f]{2}){100,4194304}")
DECODE_CALL: Final = re.compile(
    r"FromBase64String|\batob\s*\(|base64_decode|b64decode|certutil[^\n]{0,100}-decode|"
    r"\[Convert\]::FromHex|FromHexString|bytes\.fromhex|unhexlify",
    _I,
)
COMPRESSION_HINT: Final = re.compile(r"GzipStream|DeflateStream|IO\.Compression|zlib|gzip", _I)

# --- SCR-011 string obfuscation techniques -----------------------------------
OBF_CHARCODE: Final = re.compile(r"\[char\]\s*\d{1,5}|\bChrW?\(\s*\d{1,5}\s*\)", _I)
OBF_FROMCHARCODE: Final = re.compile(r"String\.fromCharCode\(([^)]{0,20000})\)", _I)
OBF_REVERSE: Final = re.compile(
    r"-join\s*\([^\n]{0,500}\)\s*\[\s*-1\s*\.\.|StrReverse|\.split\(\s*['\"]{2}\s*\)\s*\."
    r"reverse\(\s*\)\s*\.join",
    _I,
)
OBF_FORMAT: Final = re.compile(r"[\"'](?:\{\d{1,3}\}){2,64}[\"']\s*-f\b", _I)
OBF_BACKTICK: Final = re.compile(r"(?<=\w)`(?=\w)")
OBF_WORD: Final = re.compile(r"\b[A-Za-z][A-Za-z-]{5,40}\b")
OBF_BAT_SUBSTR: Final = re.compile(r"%\w{1,64}:~-?\d{1,6},-?\d{1,6}%")
OBF_CARET: Final = re.compile(r"\^(?=[A-Za-z])")
OBF_JSOBF_VAR: Final = re.compile(r"\b_0x[a-f0-9]{4,6}\b", _I)
OBF_JSOBF_ROT: Final = re.compile(r"push\(\s*\w{1,64}\[\s*['\"]shift['\"]\s*\]\(\s*\)\s*\)", _I)
OBF_INVOKE_OBF: Final = re.compile(r"\$\{[^}\n]{1,3}\}|-bxor\b|\[string\]::join", _I)
OBF_JSFUCK: Final = re.compile(r"[\[\]()!+]{50,100000}")
OBF_IDENT: Final = re.compile(r"\b[A-Za-z_][A-Za-z0-9_]{9,63}\b")
OBF_KNOWN_CMDLET: Final = re.compile(
    r"\b(?:invoke-expression|invoke-webrequest|new-object|downloadstring|start-process|"
    r"frombase64string|invoke-command|set-variable|get-variable)\b",
    _I,
)
OBF_LONG_LINE: Final = 5000

# --- SCR-012 persistence -------------------------------------------------------
PERSISTENCE: Final = _compile(
    _I,
    SCR_PER_RUNKEY=r"\\CurrentVersion\\(?:Run|RunOnce|RunServices|Policies\\Explorer\\Run)\b",
    SCR_PER_WINLOGON=r"\\Winlogon\\(?:Shell|Userinit)",
    SCR_PER_IFEO=r"\\Image File Execution Options\\",
    SCR_PER_STARTUP=r"\\Microsoft\\Windows\\Start Menu\\Programs\\Startup",
    SCR_PER_SC_CREATE=r"\bsc(?:\.exe)?\s+create\s",
    SCR_PER_NEWSERVICE=r"\bNew-Service\b",
    SCR_PER_WMI=r"__EventFilter|CommandLineEventConsumer",
    SCR_PER_INPROC=r"\\InprocServer32",
    SCR_PER_NEW_ITEMPROP=r"New-ItemProperty\s[^\n]{0,300}\\CurrentVersion\\Run",
    SCR_PER_SET_ITEMPROP=r"Set-ItemProperty\s[^\n]{0,300}\\Run",
    SCR_PER_REG_ADD=r"\breg(?:\.exe)?\s+add\s[^\n]{0,300}\\(?:Run|RunOnce)\b",
    SCR_PER_REGWRITE=r"\.RegWrite\s*\(?\s*\"HK(?:CU|LM)\\[^\"\n]{0,300}\\Run",
    SCR_PER_REG_TASK=r"\bRegister-ScheduledTask\b|\bNew-ScheduledTaskAction\b",
    SCR_PER_SCHTASKS=r"\bschtasks(?:\.exe)?[^\n]{0,200}/create",
    SCR_PER_WMI_INSTANCE=r"Set-WmiInstance[^\n]{0,300}__EventFilter",
    SCR_PER_ENV_STARTUP=r"\$env:APPDATA\\Microsoft\\Windows\\Start Menu\\Programs\\Startup",
    SCR_PER_SHELL_STARTUP=r"shell:startup",
    SCR_PER_CRONTAB=r"crontab\s+-l[^\n]{0,300}\|[^\n]{0,300}crontab\s+-|crontab\s+-\s|/etc/cron",
    SCR_PER_BASHRC=r">>\s*~/\.bashrc",
    SCR_PER_SYSTEMCTL=r"systemctl\s+enable|/etc/systemd/system/",
    SCR_PER_LAUNCHD=r"~/Library/LaunchAgents|/Library/LaunchDaemons",
)

# --- SCR-013 security product tampering (STR-016 list) -----------------------
DEFENSE_TAMPER: Final = _compile(
    _I,
    SCR_DEF_MPPREF_DISABLE=(
        r"Set-MpPreference\s[^\n]{0,300}-Disable(?:RealtimeMonitoring|BehaviorMonitoring|"
        r"IOAVProtection|ScriptScanning)\s+\$?(?:true|1)\b"
    ),
    SCR_DEF_MPPREF_EXCL=r"Add-MpPreference\s[^\n]{0,300}-Exclusion(?:Path|Process|Extension)",
    SCR_DEF_ANTISPYWARE=r"DisableAntiSpyware",
    SCR_DEF_REALTIME=r"DisableRealtimeMonitoring",
    SCR_DEF_SC_WINDEFEND=r"\bsc(?:\.exe)?\s+(?:stop|config)\s+WinDefend",
    SCR_DEF_FIREWALL=r"netsh\s+advfirewall\s+set\s+\w{1,32}\s+state\s+off",
    SCR_DEF_MPCMDRUN=r"MpCmdRun(?:\.exe)?\s+-RemoveDefinitions",
)

# --- SCR-014 environment / sandbox checks -------------------------------------
ENV_CHECKS: Final = _compile(
    _I,
    SCR_ENV_CS=r"Win32_ComputerSystem[^\n]{0,300}(?:Model|Manufacturer|TotalPhysicalMemory)",
    SCR_ENV_BIOS=r"Win32_BIOS",
    SCR_ENV_CORES=r"Win32_Processor[^\n]{0,300}NumberOfCores",
    SCR_ENV_DOMAIN=r"(?:\$env:|%)USERDOMAIN",
    SCR_ENV_USERNAME_CMP=r"(?:\$env:|%)USERNAME%?\s*(?:-eq|-ne|-like|-match|==|!=|<>|=)",
    SCR_ENV_PARTOFDOMAIN=r"PartOfDomain",
    SCR_ENV_VIDEO=r"Get-WmiObject\s+Win32_VideoController",
    SCR_ENV_SLEEP_PS=r"Start-Sleep\s+-s(?:econds)?\s+\d{3,9}",
    SCR_ENV_SLEEP_WSH=r"WScript\.Sleep\s*\(?\s*\d{5,10}",
    SCR_ENV_TIMEOUT=r"\btimeout\s+/t\s+\d{3,9}",
    SCR_ENV_PING=r"\bping\s+-n\s+\d{2,9}\s+127\.0\.0\.1",
    SCR_ENV_GEOIP=r"ip-api\.com|ipinfo\.io|ipapi\.co|geolocation",
    SCR_ENV_CULTURE=r"Get-Culture|GetUserDefaultUILanguage",
    SCR_ENV_VM_STRINGS=(
        r"VBoxGuest|VBoxService|VBoxTray|vmtoolsd|vmhgfs|vmmouse|HARDWARE\\ACPI\\DSDT\\VBOX__|"
        r"qemu-ga|SbieDll\.dll|cmdvrt32\.dll|VMwareVMware|KVMKVMKVM|Microsoft Hv|prl_tools"
    ),
)

# --- SCR-015 credential harvesting ----------------------------------------------
CREDENTIALS: Final = _compile(
    _I,
    SCR_CRED_COMSVCS=r"comsvcs(?:\.dll)?[,\s]+(?:#24|MiniDump)",
    SCR_CRED_PROCDUMP=r"procdump(?:64)?(?:\.exe)?\s[^\n]{0,200}-ma\s[^\n]{0,200}lsass",
    SCR_CRED_MIMIKATZ=r"sekurlsa::|lsadump::|kerberos::golden",
    SCR_CRED_REGSAVE=r"\breg(?:\.exe)?\s+save\s+hklm\\(?:sam|security|system)",
    SCR_CRED_NTDSUTIL=r"ntdsutil[^\n]{0,200}\"ifm\"",
    SCR_CRED_GETCRED=r"\$\w{1,64}\.GetNetworkCredential\(\)\.Password",
    SCR_CRED_PICKER=r"CredentialPicker",
    SCR_CRED_VAULT=r"\[Windows\.Security\.Credentials\.PasswordVault\]",
    SCR_CRED_CMDKEY=r"\bcmdkey\s+/list",
    SCR_CRED_VAULTCMD=r"\bvaultcmd\b",
)
CRED_GETCREDENTIAL: Final = re.compile(r"Get-Credential[^\n]{0,300}-Message", _I)
BROWSER_PATHS: Final = re.compile(
    r"\\User Data\\Default\\(?:Login Data|Cookies|Web Data)|Local State|logins\.json|"
    r"key[34]\.db|cookies\.sqlite|wallet\.dat|\\Telegram Desktop\\tdata",
    _I,
)
COPY_CMD: Final = re.compile(r"\bCopy-Item\b|\bcopy\s|shutil\.copy|\bxcopy\b|\brobocopy\b", _I)

# --- SCR-016 self-extraction ---------------------------------------------------
SELF_EXTRACT: Final = _compile(
    _I,
    SCR_SELF_BAT=(
        r"(?:%~f0|%0\b)[^\n]{0,300}(?:findstr|more\s+\+\d{1,6}|\btype\b|certutil\s+-decode)|"
        r"(?:findstr|more\s+\+\d{1,6}|\btype\b|certutil\s+-decode)[^\n]{0,300}(?:%~f0|%0\b)"
    ),
    SCR_SELF_PS=(
        r"(?:\$MyInvocation\.MyCommand\.(?:Path|Definition)|\$PSCommandPath)[^\n]{0,300}"
        r"(?:Get-Content|ReadAllBytes|-Tail|Select-String)|(?:Get-Content|ReadAllBytes|"
        r"Select-String)[^\n]{0,300}(?:\$MyInvocation\.MyCommand\.(?:Path|Definition)|"
        r"\$PSCommandPath)"
    ),
    SCR_SELF_VBS=r"WScript\.ScriptFullName[^\n]{0,300}OpenTextFile|OpenTextFile[^\n]{0,300}"
    r"WScript\.ScriptFullName",
    SCR_SELF_LNK=r"\.lnk\b[^\n]{0,300}(?:findstr|Get-Content|Select-String|Seek)|"
    r"(?:findstr|Get-Content|Select-String|Seek)[^\n]{0,300}\.lnk\b",
)
#: ``:payload`` / ``::`` marker line followed by >= 1 KB of base64 (checked in code).
SELF_MARKER: Final = re.compile(r"^(?::payload\b|::)[^\n]{0,80}$", re.MULTILINE)
B64_RUN_1K: Final = re.compile(r"[A-Za-z0-9+/=\r\n]{1024,8388608}")
SELF_DECODE_EXEC: Final = re.compile(
    r"certutil[^\n]{0,100}-decode|FromBase64String|\biex\b|Invoke-Expression|\bExecute\b|"
    r"\bstart\s|Start-Process|\.Run\b",
    _I,
)

# --- SCR-017 PowerShell .NET / COM memory use ---------------------------------
PS_MEMORY: Final = _compile(
    _I,
    SCR_PSM_VALLOC=r"\bVirtualAlloc(?:Ex)?\b",
    SCR_PSM_WPM=r"\bWriteProcessMemory\b",
    SCR_PSM_CRT=r"\bCreate(?:Remote)?Thread\b",
    SCR_PSM_RTLMOVE=r"\bRtlMoveMemory\b",
    SCR_PSM_MARSHAL_COPY=r"Marshal\]?::Copy\b|\bMarshal\.Copy\b",
    SCR_PSM_DELEGATE=r"GetDelegateForFunctionPointer",
    SCR_PSM_OPENPROCESS=r"\bOpenProcess\b",
)
PS_SHELLCODE_ARRAY: Final = re.compile(
    r"\[Byte\[\]\]\s*\$\w{1,64}\s*=\s*(?:0x[0-9a-f]{1,2}\s*,\s*){99,1000000}0x[0-9a-f]{1,2}", _I
)

# --- SCR-018 WSH objects ---------------------------------------------------------
WSH_OBJECTS: Final = re.compile(
    r"(?:CreateObject|new\s+ActiveXObject|GetObject)\s*\(\s*[\"'](?P<progid>WScript\.Shell|"
    r"Shell\.Application|Scripting\.FileSystemObject|WScript\.Network|Schedule\.Service|"
    r"winmgmts:[^\"'\n]{0,200})[\"']",
    _I,
)

# --- SCR-019 HTA window settings -----------------------------------------------
HTA_TAG: Final = re.compile(r"<hta:application\b[^>]{0,4000}>", _I)
HTA_ATTRS: Final = _compile(
    _I,
    SCR_HTA_MINIMIZE=r"windowstate\s*=\s*[\"']?minimize",
    SCR_HTA_NOTASKBAR=r"showintaskbar\s*=\s*[\"']?no",
    SCR_HTA_NOBORDER=r"border\s*=\s*[\"']?none",
    SCR_HTA_NOCAPTION=r"caption\s*=\s*[\"']?no",
    SCR_HTA_INVISIBLE=r"visible\s*=\s*[\"']?no",
)
HTA_SCRIPT: Final = _compile(
    _I,
    SCR_HTA_RESIZE0=r"window\.resizeTo\(\s*0\s*,\s*0",
    SCR_HTA_MOVEOFF=r"window\.moveTo\(\s*-\d{3,6}",
    SCR_HTA_SELFCLOSE=r"\bself\.close\(\)|\bwindow\.close\(\)",
)

# --- SCR-020 WSF / SCT remote script / scriptlet registration ----------------
REMOTE_SCRIPT_SRC: Final = re.compile(
    r"<script\b[^>]{0,1000}?\bsrc\s*=\s*[\"']?(?:https?:|\\\\)[^\"'\s>]{0,2048}", _I
)
SCRIPT_LANGUAGE: Final = re.compile(r"\blanguage\s*=\s*[\"']?(?P<lang>[A-Za-z0-9.]{1,32})", _I)
WSH_LANGUAGE: Final = re.compile(r"\blanguage\s*=\s*[\"']?(?:VBScript|JScript)", _I)
SCRIPTLET: Final = re.compile(r"<scriptlet\b", _I)
REGISTRATION: Final = re.compile(r"<registration\b[^>]{0,2000}\bprogid\s*=", _I)

# --- SCR-021 BAT self-hiding / self-deleting -----------------------------------
BAT_RELAUNCH: Final = _compile(
    _I,
    SCR_BAT_START_MIN=r"\bstart\s+(?:\"\"\s+)?/min\s[^\n]{0,300}%~?0",
    SCR_BAT_PS_HIDDEN=r"powershell[^\n]{0,300}-w(?:indowstyle)?\s+h[^\n]{0,300}%~?f?0",
    SCR_BAT_MSHTA=(
        r"mshta\s+vbscript:[^\n]{0,500}CreateObject\(\s*\"WScript\.Shell\"\s*\)\.Run[^\n]{0,500},"
        r"\s*0"
    ),
)
BAT_SELFDELETE: Final = _compile(
    _I,
    SCR_BAT_DEL_SELF=r"\bdel\s+(?:/[fq]\s+){0,4}\"?%~?f?0\"?",
    SCR_BAT_GOTO_DEL=r"\(goto\)\s*2>nul\s*&\s*del\s+\"%~f0\"",
)

# --- SCR-022 shell system modification ----------------------------------------
SHELL_TAMPER: Final = _compile(
    _I,
    SCR_SH_HISTORY_C=r"\bhistory\s+-c\b",
    SCR_SH_UNSET_HIST=r"\bunset\s+HISTFILE\b",
    SCR_SH_HISTFILE_NULL=r"HISTFILE=/dev/null",
    SCR_SH_CHATTR=r"\bchattr\s+[+-]i\b",
    SCR_SH_SETUID=r"\bchmod\s+(?:\+s|[0-7]?[4-7][0-7]{3})\s",
    SCR_SH_AUTHKEYS=r"\becho\s[^\n]{0,1000}>>\s*[^\n]{0,300}authorized_keys",
    SCR_SH_PKILL_MINER=r"\bpkill\s+-9\s+(?:xmrig|kdevtmpfsi|kinsing)",
    SCR_SH_IPTABLES_F=r"\biptables\s+-F\b",
    SCR_SH_SETENFORCE=r"\bsetenforce\s+0\b",
    SCR_SH_PROC_SYS=r"/proc/sys/kernel/(?:nmi_watchdog|randomize_va_space)",
)

# --- SCR-023 Python dynamic loading / shellcode --------------------------------
PY_LOADER: Final = _compile(
    _I,
    SCR_PY_MARSHAL=r"\bmarshal\.loads\b",
    SCR_PY_ZLIB_B64=r"zlib\.decompress\(\s*base64\.b64decode",
    SCR_PY_EXEC_DECODE=r"\bexec\(\s*(?:zlib|base64|marshal|bytes\.fromhex|codecs\.decode)",
    SCR_PY_CTYPES_K32=r"ctypes\.windll\.kernel32\.(?:VirtualAlloc|RtlMoveMemory|CreateThread)",
    SCR_PY_MMAP_EXEC=r"mmap\.mmap\([^\n]{0,300}PROT_EXEC",
    SCR_PY_IMPORT_DYN=r"__import__\(\s*['\"](?:base64|zlib|marshal)",
    SCR_PY_PYARMOR=r"__pyarmor__",
)
PY_CTYPES: Final = re.compile(r"\bctypes\b", _I)
PY_EXEC_MEM: Final = re.compile(r"VirtualAlloc|PROT_EXEC", _I)
PY_BYTES: Final = re.compile(
    r"b[\"'](?:\\x[0-9a-f]{2}){16,100000}|bytearray\(|bytes\.fromhex\(", _I
)
