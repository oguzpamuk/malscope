"""PE family constants: API sets (CL 14.2), section-name lists, import helpers.

Import names are normalised like the catalog prescribes (8.3 intro): lower-case
and without the ``A``/``W``/``Ex``/``ExA``/``ExW`` suffix. Our own normaliser
is applied to the *raw* ``PeImport.name`` so matching does not depend on the
analyzer's ``name_norm`` implementation; API sets are written in canonical
CamelCase and normalised with the same function.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from typing import Final

from malscope.checks.gen._regex import register
from malscope.core.enums import EvidenceForm, EvidenceKind
from malscope.core.models import Evidence
from malscope.core.parsed import PeImport, PeModel

_SUFFIX: Final = re.compile(r"(?<=[a-z0-9_])(?:ExA|ExW|Ex|A|W)$")


def norm_api(name: str) -> str:
    """Normalise an API name: strip ``A/W/Ex/ExA/ExW`` (camel-case boundary), lower-case."""
    return _SUFFIX.sub("", name).lower()


def api_set(*names: str) -> frozenset[str]:
    """Normalised frozenset of canonical API names."""
    return frozenset(norm_api(n) for n in names)


def import_map(pe: PeModel) -> dict[str, PeImport]:
    """Map normalised imported names to their first import record."""
    out: dict[str, PeImport] = {}
    for imp in pe.imports:
        key = norm_api(imp.name) if imp.name else imp.name_norm
        if key and key not in out:
            out[key] = imp
    return out


def import_evidence(
    imports: dict[str, PeImport], names: Iterable[str], *, raises: bool = False
) -> list[Evidence]:
    """``import`` evidence (``dll!Function``, kind ``inferred``) for present names."""
    out = []
    for n in sorted(set(names)):
        imp = imports.get(n)
        if imp is None:
            continue
        label = f"{imp.dll.lower()}!{imp.name or f'#{imp.ordinal}'}"
        if imp.delay_load:
            label += " (delay-load)"
        out.append(
            Evidence(
                form=EvidenceForm.IMPORT,
                value=label,
                kind=EvidenceKind.INFERRED,
                raises_severity=raises,
            )
        )
    return out


def present(imports: dict[str, PeImport], names: frozenset[str]) -> set[str]:
    """Names of ``names`` present in the import map."""
    return {n for n in names if n in imports}


# --------------------------------------------------------------------------- #
# Section names (PE-001 / PE-002)
# --------------------------------------------------------------------------- #
PACKER_SECTIONS: Final[dict[str, str]] = {
    **dict.fromkeys(("UPX0", "UPX1", "UPX2", "UPX!", ".UPX"), "UPX"),
    ".themida": "Themida",
    ".winlice": "WinLicense",
    **dict.fromkeys((".vmp0", ".vmp1", ".vmp2"), "VMProtect"),
    **dict.fromkeys((".enigma1", ".enigma2"), "Enigma"),
    **dict.fromkeys((".aspack", ".adata"), "ASPack"),
    **dict.fromkeys((".MPRESS1", ".MPRESS2"), "MPRESS"),
    ".petite": "Petite",
    ".packed": "generic packer",
    **dict.fromkeys((".nsp0", ".nsp1"), "NsPack"),
    ".perplex": "Perplex",
    **dict.fromkeys((".yP", ".y0da"), "Yoda"),
    ".boom": "Boomerang",
    ".ccg": "CCG",
    ".kkrunchy": "kkrunchy",
    ".Upack": "Upack",
    ".ByDwing": "Upack",
    "pebundle": "PEBundle",
    "PEPACK!!": "PEPack",
    ".taz": "PESpin",
    ".mew": "MEW",
    ".MaskPE": "MaskPE",
    ".rlpack": "RLPack",
    ".spack": "SimplePack",
    ".svkp": "SVKP",
    **dict.fromkeys((".shrink1", ".shrink2"), "Shrinker"),
    **dict.fromkeys((".pec1", ".pec2"), "PECompact"),
    "PELOCKnt": "PELock",
    **dict.fromkeys((".neolite", ".neolit"), "NeoLite"),
    ".ConfuserEx": "ConfuserEx",
}
KNOWN_SECTIONS: Final = frozenset(
    [
        ".text",
        ".rdata",
        ".data",
        ".bss",
        ".rsrc",
        ".reloc",
        ".pdata",
        ".tls",
        ".idata",
        ".edata",
        ".CRT",
        ".gfids",
        ".00cfg",
        ".didat",
        ".xdata",
        ".debug",
        ".orpc",
        ".sxdata",
        ".textbss",
        ".itext",
        ".didata",
        ".ndata",
        ".rodata",
        ".eh_fram",
        ".gnu_deb",
        ".symtab",
        "/4",
        "/14",
        "/19",
        "/29",
        "/41",
        "/55",
        "/67",
        "/80",
        "/91",
        ".ptext",
        ".wixburn",
        "CODE",
        "DATA",
        "BSS",
        ".stab",
        ".stabstr",
        "_RDATA",
        ".retplne",
        ".voltbl",
        ".fptable",
        ".msvcjmc",
        ".cfguard",
    ]
)
#: MinGW long-name references (``/<offset into string table>``).
MINGW_LONG_NAME: Final = re.compile(r"\A/\d{1,6}\Z")


def section_name(raw: str) -> str:
    """Section name with trailing NULs removed."""
    return raw.rstrip("\x00")


# --------------------------------------------------------------------------- #
# API sets (CL 14.2)
# --------------------------------------------------------------------------- #
LOADER_ALLOC: Final = api_set("VirtualAlloc", "NtAllocateVirtualMemory", "HeapCreate")
LOADER_PROTECT: Final = api_set(
    "VirtualProtect", "NtProtectVirtualMemory", "RtlMoveMemory", "RtlCopyMemory"
)
LOADER_EXEC: Final = api_set("CreateThread", "NtCreateThreadEx", "RtlCreateUserThread")
CALLBACK_ABUSE: Final = api_set(
    "EnumSystemLocalesA",
    "EnumWindows",
    "EnumChildWindows",
    "CreateThreadpoolWait",
    "CertEnumSystemStore",
    "EnumDisplayMonitors",
    "EnumFontFamiliesEx",
    "CreateTimerQueueTimer",
)
#: PE-010 patterns: name -> list of alternative groups (each group: any one name).
INJECTION_PATTERNS: Final[dict[str, tuple[frozenset[str], ...]]] = {
    "classic remote thread": (
        api_set("OpenProcess"),
        api_set("VirtualAllocEx", "NtAllocateVirtualMemory"),
        api_set("WriteProcessMemory", "NtWriteVirtualMemory"),
        api_set("CreateRemoteThread", "NtCreateThreadEx", "RtlCreateUserThread"),
    ),
    "APC injection": (
        api_set("OpenThread", "CreateProcess"),
        api_set("QueueUserAPC", "NtQueueApcThread"),
        api_set("WriteProcessMemory"),
    ),
    "process hollowing": (
        api_set("CreateProcess"),
        api_set("NtUnmapViewOfSection", "ZwUnmapViewOfSection"),
        api_set("SetThreadContext"),
        api_set("ResumeThread"),
    ),
    "section mapping": (api_set("NtCreateSection"), api_set("NtMapViewOfSection")),
}
ANTI_DEBUG: Final = api_set(
    "IsDebuggerPresent",
    "CheckRemoteDebuggerPresent",
    "NtQueryInformationProcess",
    "ZwQueryInformationProcess",
    "NtSetInformationThread",
    "OutputDebugString",
)
KEYBOARD_HOOK: Final = api_set("SetWindowsHookEx")
KEY_STATE: Final = api_set("GetAsyncKeyState", "GetKeyState")
KEYBOARD_SUPPORT: Final = api_set("GetKeyboardState", "GetKeyState")
RAW_INPUT: Final = (api_set("RegisterRawInputDevices"), api_set("GetRawInputData"))
SCREEN: Final = (
    api_set("BitBlt"),
    api_set("GetDC", "GetWindowDC"),
    api_set("CreateCompatibleBitmap"),
)
CLIPBOARD: Final = (api_set("GetClipboardData"), api_set("OpenClipboard"))
CRED_APIS: Final = api_set(
    "CryptUnprotectData",
    "CredEnumerate",
    "CredRead",
    "LsaRetrievePrivateData",
    "SamIConnect",
    "MiniDumpWriteDump",
)
TOOLHELP: Final = (
    api_set("CreateToolhelp32Snapshot"),
    api_set("Process32First"),
    api_set("Process32Next"),
)
ENV_PROBES: Final = api_set(
    "GetSystemInfo", "GlobalMemoryStatusEx", "GetDiskFreeSpaceEx", "GetSystemMetrics"
)
REG_SET: Final = api_set("RegSetValueEx")
REG_OPEN: Final = api_set("RegCreateKeyEx", "RegOpenKeyEx")
SERVICE: Final = api_set("CreateService", "ChangeServiceConfig", "ChangeServiceConfig2")
NET_APIS: Final = api_set(
    "InternetOpen", "InternetOpenUrl", "InternetReadFile", "HttpSendRequest", "URLDownloadToFile"
)
NET_PREFIXES: Final = ("winhttp", "dnsquery")
SOCKET_INIT: Final = api_set("WSAStartup")
SOCKET_IO: Final = api_set("connect", "send", "recv")
EXEC_APIS: Final = api_set("ShellExecute", "CreateProcess", "WinExec")
DOWNLOAD_URL: Final = api_set("InternetOpenUrl", "WinHttpOpenRequest")
DRIVER_APIS: Final = api_set(
    "MmMapIoSpace",
    "MmMapIoSpaceEx",
    "ZwTerminateProcess",
    "ZwOpenProcess",
    "ObRegisterCallbacks",
    "PsSetCreateProcessNotifyRoutine",
    "PsSetCreateProcessNotifyRoutineEx",
    "CmRegisterCallback",
    "CmRegisterCallbackEx",
    "ZwMapViewOfSection",
)
DRIVER_KILL: Final = api_set(
    "ZwTerminateProcess",
    "ObUnRegisterCallbacks",
    "CmUnRegisterCallback",
    "PsSetCreateProcessNotifyRoutine",
)
DRIVER_PHYSMEM: Final = api_set("MmMapIoSpace", "MmMapIoSpaceEx")
FILE_ENUM: Final = (api_set("FindFirstFile"), api_set("FindNextFile"))
CRYPT_APIS: Final = api_set(
    "CryptEncrypt", "BCryptEncrypt", "CryptGenKey", "CryptImportKey", "BCryptGenerateSymmetricKey"
)
DEFENSE_PATCH: Final = api_set("VirtualProtect", "WriteProcessMemory")
UNHOOK_MAP: Final = api_set("NtMapViewOfSection", "MapViewOfFile")
#: APIs of PE-009/010/017 sets searched as strings by PE-037 (canonical names).
DYNAMIC_API_NAMES: Final = (
    "VirtualAlloc",
    "VirtualAllocEx",
    "NtAllocateVirtualMemory",
    "VirtualProtect",
    "NtProtectVirtualMemory",
    "RtlMoveMemory",
    "RtlCopyMemory",
    "CreateThread",
    "NtCreateThreadEx",
    "RtlCreateUserThread",
    "OpenProcess",
    "WriteProcessMemory",
    "NtWriteVirtualMemory",
    "CreateRemoteThread",
    "QueueUserAPC",
    "NtQueueApcThread",
    "NtUnmapViewOfSection",
    "ZwUnmapViewOfSection",
    "SetThreadContext",
    "ResumeThread",
    "NtCreateSection",
    "NtMapViewOfSection",
    "OpenThread",
    "UpdateProcThreadAttribute",
    "InitializeProcThreadAttributeList",
    "SetProcessMitigationPolicy",
    "AmsiScanBuffer",
    "EtwEventWrite",
    "NtTraceEvent",
)

DYNAMIC_API_RE: Final = register(
    "PE_API_STRING_01",
    r"\b(?:" + "|".join(sorted(DYNAMIC_API_NAMES, key=len, reverse=True)) + r")(?:Ex)?[AW]?\b",
    flags=0,
    max_len=40,
)
AMSI_RE: Final = register(
    "PE_AMSI_01", r"\bAmsiScanBuffer\b|\bAmsiOpenSession\b|\bamsi\.dll\b", max_len=16
)
ETW_RE: Final = register("PE_ETW_01", r"\bEtwEventWrite\b|\bNtTraceEvent\b", flags=0, max_len=16)
PPID_RE: Final = register(
    "PE_PPID_01", r"PROC_THREAD_ATTRIBUTE_PARENT_PROCESS", flags=0, max_len=40
)
NTDLL_PATH_RE: Final = register(
    "PE_NTDLL_PATH_01", r"\\KnownDlls\\ntdll\.dll|C:\\Windows\\System32\\ntdll\.dll", max_len=32
)
CRED_STRINGS_RE: Final = register(
    "PE_CRED_STR_01", r"\blsass\b|Login Data|logins\.json|\bwallet\b", max_len=12
)
LSASS_RE: Final = register("PE_LSASS_STR_01", r"\blsass\b", max_len=8)
TASK_COM_RE: Final = register(
    "PE_TASK_COM_01", r"\bITaskService\b|\{?0F87369F-A4E5-4CFC-BD3E-73E6154572DD\}?", max_len=40
)
DEVICE_RE: Final = register(
    "PE_DEVICE_01", r"\\Device\\[A-Za-z0-9_]{1,64}|\\DosDevices\\[A-Za-z0-9_]{1,64}", max_len=80
)
PHYSMEM_RE: Final = register("PE_PHYSMEM_01", r"\\Device\\PhysicalMemory", max_len=24)
MSR_RE: Final = (
    register("PE_MSR_01", r"\b_{0,2}readmsr\b", max_len=12),
    register("PE_MSR_02", r"\b_{0,2}writemsr\b", max_len=12),
)
CRYPTO_STRING_RE: Final = register(
    "PE_CRYPTO_STR_01",
    r"\bAES\b|\bChaCha20\b|\bSalsa20\b|\bRSA\b|expand 32-byte k",
    flags=0,
    max_len=20,
)
RANSOM_EXT_RE: Final = register(
    "PE_RANSOM_EXT_01",
    r"\.(?:docx?|xlsx?|pptx?|pdf|jpe?g|png|sql|mdb|accdb|bak|vmdk|vhdx?|zip|rar|7z|psd|dwg|txt|"
    r"csv|odt|ods|odp|rtf|sqlite|dbf|mp4|avi|mov|gif|bmp|tiff?|cpp|java|php|pst|ost|ova|vdi|vmx|"
    r"tar|gz|tgz|iso|pem|pfx|wallet|svg|indd|cdr|mdf|ldf|ibd|frm|backup|dat|key)\b",
    max_len=12,
)
