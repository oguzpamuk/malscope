"""PE-023: Fake or inconsistent VersionInfo (catalog 8.3).

What: the ``StringFileInfo`` table is read (case-insensitive keys). Hit when
(a) ``CompanyName`` contains Microsoft, Google, Adobe, Mozilla, Apple, Oracle,
Intel, NVIDIA, Cisco or Zoom (word match) and the security directory is empty;
(b) ``OriginalFilename``/``InternalName`` is a well-known system file name
(``svchost.exe``, ``explorer.exe``, ``lsass.exe`` ...) and the file is
unsigned; (c) the ``OriginalFilename`` extension contradicts the real type
(``.dll`` on ``pe_exe``, ``.exe`` on ``pe_dll``, ``.sys`` outside drivers).

Why: masquerading as a known publisher; unsigned "Microsoft Corporation" is
named explicitly in CL 11.3 (CL 4.1).

Severity: medium; high when ``CompanyName`` contains Microsoft and the file is
unsigned.

FP: low-medium.
"""

from __future__ import annotations

import re

from malscope.checks.gen._base import ev, finish
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import EvidenceForm, ScoreCategory, Severity
from malscope.core.filetypes import FileType
from malscope.core.modelkeys import PE

_VENDORS = re.compile(
    r"\b(Microsoft|Google|Adobe|Mozilla|Apple|Oracle|Intel|NVIDIA|Cisco|Zoom)\b", re.I
)
SYSTEM_FILES = frozenset(
    [
        "svchost.exe",
        "explorer.exe",
        "lsass.exe",
        "rundll32.exe",
        "notepad.exe",
        "chrome.exe",
        "csrss.exe",
        "winlogon.exe",
        "services.exe",
        "smss.exe",
        "taskhost.exe",
        "taskhostw.exe",
        "dllhost.exe",
        "conhost.exe",
        "spoolsv.exe",
        "wininit.exe",
        "cmd.exe",
        "powershell.exe",
        "regsvr32.exe",
        "msedge.exe",
        "firefox.exe",
    ]
)


@check(
    id="PE-023",
    title="Spoofed or inconsistent VersionInfo",
    description=(
        "Version resources claim a well-known vendor or system file name without a "
        "signature, or contradict the real file type (CL 4.1)."
    ),
    recommendation="Compare with the genuine vendor file (hash, signature, path).",
    applies_to=("pe_group",),
    default_severity=Severity.MEDIUM,
    score_category=ScoreCategory.STRUCTURE,
    rule_ref="11.3/structure/timestamp_versioninfo",
    dedup_key="metadata_anomaly",
    attack=("T1036.005",),
    models=(PE,),
    checklist_ref="4.1",
)
def pe_versioninfo_spoof(ctx: CheckContext) -> CheckOutcome:
    """Evaluate VersionInfo conditions (a)-(c)."""
    pe = ctx.model(PE)
    info = {k.lower(): v for k, v in pe.version_info.items()}
    evidence = []
    escalate = False
    company = info.get("companyname", "")
    m = _VENDORS.search(company)
    if m and not pe.is_signed:
        raises = m.group(1).lower() == "microsoft"
        escalate |= raises
        evidence.append(ev(EvidenceForm.FIELD, f"CompanyName={company} (unsigned)", raises=raises))
    for key in ("originalfilename", "internalname"):
        value = info.get(key, "").strip()
        if value.lower() in SYSTEM_FILES and not pe.is_signed:
            evidence.append(ev(EvidenceForm.FIELD, f"{key}={value} (system file name, unsigned)"))
    original = info.get("originalfilename", "").lower().strip()
    real = ctx.real_type
    if (
        (original.endswith(".dll") and real is FileType.PE_EXE)
        or (original.endswith(".exe") and real is FileType.PE_DLL)
        or (original.endswith(".sys") and real is not FileType.PE_DRIVER)
    ):
        evidence.append(
            ev(EvidenceForm.FIELD, f"OriginalFilename={original} contradicts {real.value}")
        )
    return finish(
        evidence,
        severity=Severity.HIGH if escalate else None,
        reason="unsigned file claims Microsoft as CompanyName" if escalate else None,
    )
