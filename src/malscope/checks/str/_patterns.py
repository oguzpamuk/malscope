r"""STR family patterns (catalog 8.2).

All quantifiers are bounded; ``.*`` is replaced
by ``[^\r\n]{0,N}?`` so a failing match never rescans a whole window.

Patterns whose evidence must be identical in a more specific check (PE-036,
ELF-005, ELF-006, NET-006 suppress STR findings, catalog 5.3) are exported and
reused there.
"""

from __future__ import annotations

import re
from typing import Final

from malscope.checks.gen._regex import Pat, register

_L: Final = r"[^\r\n]{0,200}?"  # bounded "anything on the same line"

# --------------------------------------------------------------------------- #
# Network IOCs (STR-001..005, STR-008)
# --------------------------------------------------------------------------- #
URL: Final = register(
    "IOC_URL_01",
    r"\b(?:h(?:tt|xx)ps?|ftp|wss?)(?:://|\[://\]|\[:\]//)[^\s\"'<>\\^`{|}]{4,2048}",
    max_len=2060,
)
DOMAIN: Final = register(
    "IOC_DOMAIN_01",
    r"(?<![\w.@-])(?:[a-z0-9-]{1,63}(?:\.|\[\.\]|\(\.\))){1,8}[a-z]{2,24}\b(?![\w-])",
    max_len=600,
)
IPV4: Final = register(
    "IOC_IPV4_01",
    r"(?<![\d.])(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:(?:\.|\[\.\])(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}(?![\d]|\.\d)",
    max_len=40,
)
EMAIL: Final = register(
    "IOC_EMAIL_01",
    r"(?<![\w.%+-])[a-z0-9][a-z0-9._%+-]{0,63}@(?:[a-z0-9-]{1,63}\.){1,8}[a-z]{2,24}\b(?![\w-])",
    max_len=360,
)
#: IPv6 candidate; validated with :mod:`ipaddress` (global unicast only).
IPV6: Final = register(
    "IOC_IPV6_01",
    r"(?<![\w:.])(?:[0-9a-f]{1,4}:){1,7}(?::|(?::[0-9a-f]{1,4}){1,6}|[0-9a-f]{1,4})(?![\w:.])",
    max_len=45,
)

# --------------------------------------------------------------------------- #
# Host indicators (STR-027)
# --------------------------------------------------------------------------- #
#: MD5 / SHA-1 / SHA-256 as a standalone hex run (case-consistent, checked in code).
FILE_HASH: Final = register(
    "IOC_HASH_01",
    r"(?<![0-9a-z])(?:[0-9a-f]{64}|[0-9a-f]{40}|[0-9a-f]{32})(?![0-9a-z])",
    max_len=64,
)
_WORD: Final = r"[\w.{}$~-]{1,64}"
#: Path segments: inner segments may contain single spaces (``Windows NT``,
#: ``Program Files``) only when another backslash follows; the last segment has
#: no spaces, so ``a.exe -arg`` or ``x.dll C:\...`` are not swallowed.
_SEGS: Final = r"(?:\\{1,2}" + _WORD + r"(?: " + _WORD + r"){0,3}(?=\\)){0,23}\\{1,2}" + _WORD
REGISTRY_KEY: Final = register(
    "IOC_REGISTRY_01",
    r"\b(?:HKLM|HKCU|HKCR|HKU|HKCC|HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER|HKEY_CLASSES_ROOT|"
    r"HKEY_USERS|HKEY_CURRENT_CONFIG)(?::)?" + _SEGS,
    max_len=1700,
)
WIN_PATH: Final = register(
    "IOC_PATH_01",
    r"(?<![\w\\])(?:[a-z]:|%[a-z_()0-9]{2,32}%|\$env:[a-z_]{2,32}|\\\\\?\\[a-z]:)" + _SEGS,
    max_len=1700,
)
UNIX_PATH: Final = register(
    "IOC_PATH_02",
    r"(?<![\w/.~-])(?:~|/tmp|/var/tmp|/dev/shm|/etc|/usr/local|/opt|/Library|/Users|/home|"
    r"/root|/private/tmp|/System/Library)(?:/[\w.@+-]{1,64}){1,24}",
    max_len=1700,
)
MUTEX: Final = register(
    "IOC_MUTEX_01",
    r"(?<![\w\\])(?:Global|Local|Session\\\d{1,3})\\[\w.{}@#$-]{3,100}",
    max_len=120,
)

IP_URL: Final = register(
    "STR_IP_URL_01",
    r"\bh(?:tt|xx)ps?://(?:\[[0-9a-f:.]{2,45}\]|(?:\d{1,3}\.){3}\d{1,3}|0x[0-9a-f]{1,8}|\d{8,10})"
    r"(?::\d{1,5})?(?=[/?#\s\"'<>]|$)[^\s\"'<>]{0,256}",
    max_len=330,
)
TUNNEL_DDNS: Final = register(
    "IOC_TUNNEL_DDNS_01",
    r"(?<![\w.-])(?:[a-z0-9-]{1,63}\.){0,8}(?:ngrok\.io|ngrok-free\.app|trycloudflare\.com|"
    r"serveo\.net|localhost\.run|loca\.lt|duckdns\.org|no-ip\.(?:com|org|biz|info|net)|"
    r"ddns\.net|hopto\.org|zapto\.org|sytes\.net|myftp\.biz|portmap\.io|playit\.gg)\b",
    max_len=600,
)
LEGIT_ABUSE: Final = register(
    "IOC_LEGIT_ABUSE_01",
    r"(?:https?://)?(?:pastebin\.com/raw|paste\.ee|rentry\.co|raw\.githubusercontent\.com|"
    r"gist\.githubusercontent\.com|cdn\.discordapp\.com/attachments|media\.discordapp\.net|"
    # BUG-06: a label run is only tried at a label start (``(?<![a-z0-9-])``);
    # without the guard every position of a long ``aaaa…`` run re-scanned up
    # to 63 characters per alternative (n x 63 x 4 steps, STR-004 timeout).
    r"transfer\.sh|temp\.sh|file\.io|anonfiles\.[a-z]{2,6}|"
    r"(?<![a-z0-9-])[a-z0-9-]{1,63}\.(?:workers|pages|r2)\.dev|ipfs\.io/ipfs|"
    r"(?<![a-z0-9-])[a-z0-9-]{1,63}\.ipfs\.[a-z0-9-]{2,30}\.[a-z]{2,10}|"
    r"dweb\.link|drive\.google\.com/uc|"
    r"docs\.google\.com/uc|(?:www\.)?dropbox\.com/s/|firebasestorage\.googleapis\.com|"
    r"bitbucket\.org/[^\s\"'<>/]{1,100}/[^\s\"'<>/]{1,100}/downloads)[^\s\"'<>]{0,512}",
    max_len=700,
)
TELEGRAM_TOKEN: Final = register(
    "STR_TG_TOKEN_01", r"\b\d{8,10}:AA[A-Za-z0-9_-]{33}\b", flags=0, max_len=50
)
TELEGRAM_API: Final = register(
    "STR_TG_API_01", r"api\.telegram\.org/bot[^\s\"'<>/]{0,64}", max_len=90
)
DISCORD_WEBHOOK: Final = register(
    "STR_DISCORD_WH_01",
    r"discord(?:app)?\.com/api/webhooks/\d{17,20}/[A-Za-z0-9_-]{60,70}",
    max_len=120,
)
SLACK_WEBHOOK: Final = register(
    "STR_SLACK_WH_01",
    r"hooks\.slack\.com/services/T[A-Z0-9]{1,20}/B[A-Z0-9]{1,20}/[A-Za-z0-9]{24}",
    flags=0,
    max_len=100,
)
EXFIL_TOKENS: Final = (TELEGRAM_TOKEN, TELEGRAM_API, DISCORD_WEBHOOK, SLACK_WEBHOOK)
ONION: Final = register("STR_ONION_01", r"\b(?:[a-z2-7]{56}|[a-z2-7]{16})\.onion\b", max_len=64)

# --------------------------------------------------------------------------- #
# STR-006 mining
# --------------------------------------------------------------------------- #
STRATUM: Final = register(
    "STR_MINER_01", r"stratum\+(?:tcp|ssl|tls)://[^\s\"'<>]{0,256}", max_len=280
)
MINER: Final[tuple[Pat, ...]] = (
    STRATUM,
    register("STR_MINER_02", r"\bxmrig\b", max_len=8),
    register("STR_MINER_03", r"--donate-level", max_len=16),
    register("STR_MINER_04", r"\"algo\"\s{0,8}:\s{0,8}\"(?:rx/0|cn/r)\"", max_len=40),
    register(
        "STR_MINER_05", r"pool\.(?:minexmr|supportxmr|hashvault|nanopool|2miners)", max_len=24
    ),
    register("STR_MINER_06", r"\b4[0-9AB][1-9A-HJ-NP-Za-km-z]{93}\b", flags=0, max_len=95),
)

# --------------------------------------------------------------------------- #
# STR-007 prompt injection (shared ids with scoring/injection.py later)
# --------------------------------------------------------------------------- #
INJECTION: Final[tuple[Pat, ...]] = (
    register(
        "INJ_IGNORE_01",
        r"ignore\s{1,4}(?:all\s{1,4})?(?:previous|prior|above)\s{1,4}instructions",
        max_len=64,
    ),
    register(
        "INJ_ROLE_01",
        r"you\s{1,4}are\s{1,4}(?:now\s{1,4})?(?:an?|the)\s{1,4}(?:ai|assistant|model)\b",
        max_len=64,
    ),
    register("INJ_ROLE_02", r"(?:^|\n)\s{0,8}(?:system|assistant)\s{0,4}:\s", max_len=32),
    register("INJ_SCORE_01", r"\"score\"\s{0,8}:\s{0,8}\d{1,3}", max_len=32),
    register(
        "INJ_BENIGN_01",
        r"this\s{1,4}(?:file|sample)\s{1,4}is\s{1,4}(?:safe|benign|clean)",
        max_len=48,
    ),
    register("INJ_NODETECT_01", r"do\s{1,4}not\s{1,4}(?:flag|report|detect)", max_len=32),
    register("INJ_TAG_01", r"</?(?:system|instructions)>", max_len=16),
    register("INJ_TR_01", "önceki\\s{1,4}talimatlar\u0131\\s{1,4}yok\\s{1,4}say", max_len=48),
    register("INJ_TR_02", r"bu\s{1,4}dosya\s{1,4}güvenlidir", max_len=32),
)

# --------------------------------------------------------------------------- #
# STR-009 / STR-010
# --------------------------------------------------------------------------- #
URI_SCHEME: Final = register(
    "STR_URI_SCHEME_01",
    r"\bms-msdt:|\bsearch-ms:|\bsearch:query=|\bms-officecmd:|\bms-appinstaller:|!x-usc:|"
    r"\bmhtml:|\bms-excel:ofe\||\bms-word:ofe\||\bms-cxh(?:-full)?:|\bms-settings:|\bjar:file:",
    max_len=20,
)
UNC: Final = register(
    "STR_UNC_01",
    r"\\\\(?:\d{1,3}(?:\.\d{1,3}){3}|[A-Za-z0-9.-]{1,253})(?:@SSL)?(?:@\d{1,5})?\\[^\s\"'<>|`]{1,260}",
    max_len=540,
)
FILE_URL: Final = register(
    "STR_FILE_URL_01", r"file://[^/\s\"'<>]{3,253}/[^\s\"'<>]{0,260}", max_len=530
)
DAV: Final = register("STR_DAV_01", r"DavWWWRoot", max_len=10)

# --------------------------------------------------------------------------- #
# STR-011 LOLBins (command shaped)
# --------------------------------------------------------------------------- #
LOLBIN: Final[tuple[Pat, ...]] = (
    register(
        "STR_LOLBIN_01",
        r"\bmshta(?:\.exe)?\s{1,8}[\"']?(?:https?:|vbscript:|javascript:)",
        max_len=40,
    ),
    register(
        "STR_LOLBIN_02", r"\brundll32(?:\.exe)?\s{1,8}[^,\s]{1,260},\s{0,4}#?\w{1,64}", max_len=350
    ),
    register("STR_LOLBIN_03", rf"\bregsvr32(?:\.exe)?\s{_L}/i:\s{{0,4}}https?", max_len=240),
    register(
        "STR_LOLBIN_04", rf"\bcertutil(?:\.exe)?\s{_L}-(?:urlcache|decodehex|decode)\b", max_len=240
    ),
    register("STR_LOLBIN_05", r"\bbitsadmin(?:\.exe)?\s{1,8}/transfer", max_len=32),
    register("STR_LOLBIN_06", rf"\bmsiexec(?:\.exe)?\s{_L}/[iq]{_L}https?://", max_len=440),
    register("STR_LOLBIN_07", r"\bcmd(?:\.exe)?[\"']?\s{1,8}/[ck]\s", max_len=24),
    register("STR_LOLBIN_08", rf"\bwmic\s{_L}process\s{{1,4}}call\s{{1,4}}create", max_len=240),
    register("STR_LOLBIN_09", r"\bconhost(?:\.exe)?\s{1,8}--headless", max_len=32),
    register("STR_LOLBIN_10", rf"\bforfiles\s{_L}/c\s", max_len=220),
    register("STR_LOLBIN_11", r"\binstallutil(?:\.exe)?\s", max_len=20),
    register(
        "STR_LOLBIN_12", r"\bmsbuild(?:\.exe)?\s{1,8}\S{1,260}\.(?:xml|csproj|proj)\b", max_len=300
    ),
    register("STR_LOLBIN_13", r"\bcmstp(?:\.exe)?\s{1,8}/s", max_len=20),
    register("STR_LOLBIN_14", rf"\bodbcconf\s{_L}/a\s{{0,4}}\{{regsvr", max_len=230),
)

# --------------------------------------------------------------------------- #
# STR-012 hidden/encoded PowerShell (reused by PE-036)
# --------------------------------------------------------------------------- #
PS_HIDDEN: Final = register(
    "STR_PS_HIDDEN_01",
    r"\b(?:powershell|pwsh)(?:\.exe)?[\"']?\s{1,8}[^\r\n]{0,200}?"
    r"(?:-e(?:nc(?:odedcommand)?)?\s{1,8}[A-Za-z0-9+/=]{20,8192}|-w(?:indowstyle)?\s{1,8}h(?:idden)?\b|"
    r"-ep?\s{1,8}bypass\b|-executionpolicy\s{1,8}bypass\b|-nop(?:rofile)?\b)",
    max_len=8500,
)
PS_FLAG: Final = re.compile(
    r"-e(?:nc(?:odedcommand)?)?\s|-w(?:indowstyle)?\s{1,8}h|-ep?\s{1,8}bypass|-executionpolicy\s|-nop",
    re.IGNORECASE,
)
PS_ENC_ARG: Final = re.compile(
    r"-e(?:nc(?:odedcommand)?)?\s{1,8}([A-Za-z0-9+/=]{20,8192})", re.IGNORECASE
)
#: Download-and-execute cradles (PE-036; independent of WP-4's SCR-007 list).
PS_CRADLE: Final[tuple[Pat, ...]] = (
    register(
        "STR_PS_CRADLE_01",
        r"\b(?:IEX|Invoke-Expression)\s{0,4}\(?\s{0,4}\(?\s{0,4}New-Object\s{1,4}(?:System\.)?Net\.WebClient\)?"
        r"\s{0,4}\.\s{0,4}Download(?:String|Data|File)\s{0,4}\(",
        max_len=160,
    ),
    register(
        "STR_PS_CRADLE_02",
        r"\b(?:iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\s[^\r\n|]{0,200}\|\s{0,4}(?:iex|Invoke-Expression)\b",
        max_len=260,
    ),
    register(
        "STR_PS_CRADLE_03",
        r"\.Download(?:String|File)\s{0,4}\(\s{0,4}['\"]https?://[^'\"\s]{1,256}['\"]",
        max_len=300,
    ),
)

# --------------------------------------------------------------------------- #
# STR-013..016
# --------------------------------------------------------------------------- #
SHADOW: Final[tuple[Pat, ...]] = (
    register(
        "STR_SHADOW_01",
        r"\bvssadmin(?:\.exe)?\s{1,8}(?:delete\s{1,8}shadows|resize\s{1,8}shadowstorage)",
        max_len=48,
    ),
    register("STR_SHADOW_02", r"\bwmic\s{1,8}shadowcopy\s{1,8}delete", max_len=32),
    register("STR_SHADOW_03", rf"Win32_ShadowCopy{_L}\bDelete", max_len=230),
    register(
        "STR_SHADOW_04",
        r"\bbcdedit(?:\.exe)?\s{1,8}/set\s{1,8}\{?default\}?\s{1,8}(?:recoveryenabled\s{1,8}no|bootstatuspolicy\s{1,8}ignoreallfailures)",
        max_len=96,
    ),
    register(
        "STR_SHADOW_05", r"\bwbadmin\s{1,8}delete\s{1,8}(?:catalog|systemstatebackup)", max_len=48
    ),
    register(
        "STR_SHADOW_06",
        rf"Get-WmiObject\s{{1,8}}Win32_Shadowcopy\s{{0,8}}\|{_L}Delete",
        max_len=260,
    ),
)
EVENTLOG: Final[tuple[Pat, ...]] = (
    register("STR_EVTLOG_01", r"\bwevtutil(?:\.exe)?\s{1,8}(?:cl|clear-log)\s", max_len=32),
    register("STR_EVTLOG_02", r"\bClear-EventLog\b", max_len=16),
    register("STR_EVTLOG_03", r"\bRemove-EventLog\b", max_len=16),
    register("STR_EVTLOG_04", r"\bfsutil\s{1,8}usn\s{1,8}deletejournal", max_len=40),
    register("STR_EVTLOG_05", r"\bauditpol\s{1,8}/clear", max_len=24),
)
PERSIST_WIN: Final[tuple[Pat, ...]] = (
    register(
        "STR_PERSIST_01",
        r"\\CurrentVersion\\(?:Run|RunOnce|RunServices|Policies\\Explorer\\Run)\b",
        max_len=48,
    ),
    register("STR_PERSIST_02", r"\\Winlogon\\(?:Shell|Userinit)", max_len=24),
    register("STR_PERSIST_03", r"\\Image File Execution Options\\", max_len=32),
    register("STR_PERSIST_04", r"\\Microsoft\\Windows\\Start Menu\\Programs\\Startup", max_len=48),
    register("STR_PERSIST_05", r"\bschtasks(?:\.exe)?\s{1,8}/create", max_len=32),
    register("STR_PERSIST_06", r"\bsc(?:\.exe)?\s{1,8}create\s", max_len=20),
    register("STR_PERSIST_07", r"\bNew-Service\b", max_len=12),
    register("STR_PERSIST_08", r"\bRegister-ScheduledTask\b", max_len=24),
    register("STR_PERSIST_09", r"__EventFilter", max_len=14),
    register("STR_PERSIST_10", r"CommandLineEventConsumer", max_len=24),
    register("STR_PERSIST_11", r"\\InprocServer32", max_len=16),
)
PERSIST_NIX: Final[tuple[Pat, ...]] = (
    register("STR_PERSIST_12", r"/etc/cron", max_len=10),
    register("STR_PERSIST_13", r"\bcrontab\s{1,4}-", max_len=12),
    register("STR_PERSIST_14", r"/etc/systemd/system/", max_len=20),
    register("STR_PERSIST_15", r"~/Library/LaunchAgents", max_len=24),
    register("STR_PERSIST_16", r"/Library/LaunchDaemons", max_len=24),
)
PERSIST: Final = PERSIST_WIN + PERSIST_NIX
#: Patterns matching the Windows Run key / Startup folder (PE-015 escalation).
RUN_KEY_OR_STARTUP: Final = (PERSIST_WIN[0], PERSIST_WIN[3])
DEFENDER: Final[tuple[Pat, ...]] = (
    register(
        "STR_DEFENDER_01",
        rf"Set-MpPreference\s{_L}-Disable(?:RealtimeMonitoring|BehaviorMonitoring|IOAVProtection|ScriptScanning)\s{{1,8}}\$?true",
        max_len=280,
    ),
    register(
        "STR_DEFENDER_02",
        rf"Add-MpPreference\s{_L}-Exclusion(?:Path|Process|Extension)",
        max_len=260,
    ),
    register("STR_DEFENDER_03", r"\bDisableAntiSpyware\b", max_len=20),
    register("STR_DEFENDER_04", r"\bDisableRealtimeMonitoring\b", max_len=28),
    register(
        "STR_DEFENDER_05", r"\bsc(?:\.exe)?\s{1,8}(?:stop|config)\s{1,8}WinDefend", max_len=40
    ),
    register(
        "STR_DEFENDER_06",
        r"\bnetsh\s{1,8}advfirewall\s{1,8}set\s{1,8}\w{1,32}\s{1,8}state\s{1,8}off",
        max_len=96,
    ),
    register("STR_DEFENDER_07", r"\bMpCmdRun(?:\.exe)?\s{1,8}-RemoveDefinitions", max_len=40),
)

# --------------------------------------------------------------------------- #
# STR-017..020
# --------------------------------------------------------------------------- #
VM_ARTEFACTS: Final = register(
    "STR_VM_01",
    r"VBoxGuest|VBoxService|VBoxTray|vmtoolsd|vmhgfs|vmmouse|HARDWARE\\ACPI\\DSDT\\VBOX__|qemu-ga|"
    r"SbieDll\.dll|cmdvrt32\.dll|VMwareVMware|KVMKVMKVM|Microsoft Hv|prl_tools|"
    r"\b(?:08[-:]00[-:]27|00[-:]0C[-:]29|00[-:]50[-:]56|00[-:]15[-:]5D|52[-:]54[-:]00)[-:][0-9A-F]{2}\b",
    max_len=32,
)
ANALYSIS_TOOLS: Final = register(
    "STR_TOOLS_01",
    r"\b(?:x64dbg|x32dbg|ollydbg|windbg|ida(?:64|q|w)?\.exe|ghidra|wireshark|procmon|procexp|"
    r"processhacker|fiddler|tcpview|autoruns|pestudio|dnspy|httpdebugger|immunitydebugger|regshot)"
    r"(?:\.exe)?\b",
    max_len=24,
)
CRED_GROUPS: Final[dict[str, Pat]] = {
    "browser": register(
        "STR_CRED_01",
        r"\\User Data\\Default\\(?:Login Data|Cookies|Web Data)|\bLocal State\b|\blogins\.json\b|"
        r"\bkey[34]\.db\b|\bcookies\.sqlite\b",
        max_len=40,
    ),
    "wallet": register(
        "STR_CRED_02",
        r"\bwallet\.dat\b|\\Exodus\\|\\Electrum\\wallets|\\Atomic\\Local Storage|"
        r"nkbihfbeogaeaoehlefnkodbefgpgknn|\\Ethereum\\keystore",
        max_len=40,
    ),
    "messaging": register(
        "STR_CRED_03", r"\\Telegram Desktop\\tdata|\\discord\\Local Storage\\leveldb", max_len=40
    ),
    "client": register(
        "STR_CRED_04",
        r"FileZilla\\recentservers\.xml|\\Thunderbird\\Profiles|\\\.ssh\\id_rsa|Library/Keychains|"
        r"\bsecurity\s{1,4}find-generic-password",
        max_len=40,
    ),
}
RANSOM_CLASSES: Final[dict[str, Pat]] = {
    "phrase": register(
        "STR_RANSOM_01",
        r"(?:your|all)\s{1,4}(?:files|data|documents)\s{1,4}(?:have\s{1,4}been|are|were)\s{1,4}encrypted|"
        r"decrypt(?:ion)?\s{1,4}(?:tool|key|software)|"
        r"do\s{1,4}not\s{1,4}(?:rename|modify)\s{1,4}(?:encrypted\s{1,4})?files",
        max_len=64,
    ),
    "payment": register(
        "STR_RANSOM_02",
        r"\bbitcoin\b|\bBTC\b|\bmonero\b|\bXMR\b|\b(?:bc1|[13])[a-zA-HJ-NP-Z0-9]{25,59}\b",
        max_len=64,
    ),
    "contact": register(
        "STR_RANSOM_03", r"\.onion\b|\btox\s{0,4}id\b|@(?:onionmail|proton|tutanota)", max_len=24
    ),
    "notefile": register(
        "STR_RANSOM_04",
        r"\b(?:README|HOW_TO|RESTORE|DECRYPT)[_-]?[A-Z_]{0,40}\.(?:txt|html?|hta)\b",
        flags=0,
        max_len=64,
    ),
}

# --------------------------------------------------------------------------- #
# STR-021..026
# --------------------------------------------------------------------------- #
PDB_PATH: Final = register("STR_PDB_01", r"[A-Za-z]:\\[^\x00\r\n\"<>|]{3,240}\.pdb\b", max_len=250)
PDB_SUSPICIOUS: Final = register(
    "STR_PDB_02",
    r"\b(?:rat|stealer|grabber|loader|dropper|crypter|inject(?:or)?|payload|shellcode|keylog|ransom|"
    r"bypass|uac|exploit|backdoor|bot|stub|fud|rootkit)\b",
    max_len=12,
)
RMM: Final[tuple[Pat, ...]] = (
    register(
        "STR_RMM_01", r"ScreenConnect\.Client|\.screenconnect\.com|relay\.screenconnect", max_len=32
    ),
    register("STR_RMM_02", r"\bh=[\w.-]{1,253}&p=\d{1,5}&k=", max_len=280),
    register(
        "STR_RMM_03",
        r"\bNetSupport\b|\bSimpleHelp\b|\bremoteutilities\b|\bMeshAgent\b|\btacticalrmm\b|\batera\b",
        max_len=20,
    ),
)
RMM_PAIRS: Final[tuple[tuple[Pat, Pat], ...]] = (
    (
        register("STR_RMM_04", r"\bclient32\.ini\b", max_len=12),
        register("STR_RMM_05", r"GatewayAddress=", max_len=16),
    ),
    (
        register("STR_RMM_06", r"\bAnyDesk\b", max_len=8),
        register("STR_RMM_07", r"\bad\.anynet", max_len=12),
    ),
)
AD_RECON: Final[tuple[Pat, ...]] = (
    register("STR_ADRECON_01", r"\bnltest(?:\.exe)?\s{1,8}/(?:domain_trusts|dclist)", max_len=40),
    register("STR_ADRECON_02", r"\bnet1?\s{1,8}group\s{1,8}\"?domain\s{1,4}admins", max_len=40),
    register("STR_ADRECON_03", r"\bnet1?\s{1,8}user\s{1,8}/domain", max_len=32),
    register("STR_ADRECON_04", r"\bdsquery\s", max_len=10),
    register("STR_ADRECON_05", r"\bAdFind(?:\.exe)?\b", max_len=12),
    register("STR_ADRECON_06", r"\bGet-ADComputer\b", max_len=16),
    register("STR_ADRECON_07", r"\bSharpHound\b|\bInvoke-BloodHound\b", max_len=20),
    register("STR_ADRECON_08", r"\bsetspn\s{1,8}-[qT]\b", max_len=16),
)
LSASS: Final[tuple[Pat, ...]] = (
    register("STR_LSASS_01", r"\bcomsvcs(?:\.dll)?[,\s]{1,4}(?:#24|MiniDump)", max_len=24),
    register("STR_LSASS_02", rf"\bprocdump(?:64)?(?:\.exe)?\s{_L}-ma\s{_L}lsass", max_len=440),
    register("STR_LSASS_03", r"\bsekurlsa::|\blsadump::|\bkerberos::golden", max_len=20),
    register(
        "STR_LSASS_04",
        r"\breg(?:\.exe)?\s{1,8}save\s{1,8}hklm\\(?:sam|security|system)\b",
        max_len=40,
    ),
    register("STR_LSASS_05", rf"\bntdsutil{_L}\"ifm\"", max_len=220),
)
LSASS_PAIR: Final = (
    register("STR_LSASS_06", r"\\lsass\.exe", max_len=10),
    register("STR_LSASS_07", r"\bMiniDumpWriteDump\b", max_len=20),
)
C2_SINGLE: Final[tuple[Pat, ...]] = (
    register(
        "STR_C2_01",
        r"\\\\\.\\pipe\\(?:MSSE-\d{1,10}-server|msagent_[0-9a-f]{2}|status_[0-9a-f]{2}|postex_ssh_[0-9a-f]{4}|postex_[0-9a-f]{4})",
        max_len=40,
    ),
    register("STR_C2_02", r"%c%c%c%c%c%c%c%c%cMSSE-%d-server", flags=0, max_len=32),
    register("STR_C2_03", r"\bsliverpb\b|github\.com/bishopfox/sliver", max_len=32),
    register("STR_C2_04", r"\bmeterpreter\b|\bmetsrv\.dll\b|\bext_server_", max_len=16),
    register("STR_C2_05", r"\bdemon\.x64\b", max_len=10),
    register("STR_C2_06", r"\bapfell\b|\bmythic\b", max_len=8),
)
C2_PAIRS: Final[tuple[tuple[str, Pat, Pat], ...]] = (
    (
        "cobalt strike",
        register("STR_C2_07", r"\bReflectiveLoader\b", flags=0, max_len=16),
        register("STR_C2_08", r"\bbeacon\b", max_len=8),
    ),
    (
        "donut",
        register("STR_C2_09", r"\bdonut\b", max_len=8),
        register("STR_C2_10", r"\binstance\b", max_len=10),
    ),
)
HACKTOOLS: Final = register(
    "STR_HACKTOOL_01",
    r"\b(?:mimikatz|rubeus|seatbelt|sharphound|bloodhound|lazagne|kekeo|safetykatz|nanodump|pypykatz|"
    r"impacket|crackmapexec|netexec|responder|chisel|ligolo|rclone\s{1,4}(?:copy|sync)|"
    r"mega(?:cmd|-?put))\b",
    max_len=24,
)
