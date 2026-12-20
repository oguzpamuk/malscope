r"""STR-027: Host IOCs - file hash / registry key / file path / mutex (catalog 8.2).

What: host-based indicators in the text view, complementing the network IOCs
of STR-001:

* **hash** - standalone MD5 / SHA-1 / SHA-256 hex runs written in one case
  whose characters look like a digest (lookup tables, ``0000...`` runs and
  hex-encoded small integers rejected); format-internal identifiers (PDF
  ``/ID`` and ``/DocChecksum``, XMP ``uuid:``, ``{...}``) are skipped;
* **registry** - keys under ``HKLM``/``HKCU``/``HKCR``/``HKU``/``HKCC`` and their
  long forms; doubled backslashes from source literals are collapsed;
* **path** - Windows paths (drive, ``%VAR%``, ``$env:VAR`` or ``\\?\`` prefix) that end in a
  file name with an extension or sit in a user-writable location (AppData,
  Temp, ProgramData, Users\Public, Startup, Windows\Temp, Windows\Tasks), and
  Unix/macOS paths under ``/tmp``, ``/var/tmp``, ``/dev/shm``, ``/etc``,
  ``/usr/local``, ``/opt``, ``~``, ``/Library``, ``/Users``, ``/home``,
  ``/root``; Windows system paths and Program Files are dropped. User names in
  profile paths are masked (``C:\Users\<user>\...``);
* **mutex** - named kernel objects ``Global\...``, ``Local\...``,
  ``Session\N\...`` (mutexes, events and sections share the namespace).

Kinds are selected round-robin so a flood of one kind does not crowd out the
others within the evidence cap (``indicators_total`` counts the rest).
Evidence ``pattern_id`` is ``ioc.hash`` / ``ioc.registry`` / ``ioc.path`` /
``ioc.mutex`` so Aggregate adds them to the IOC list.

Why: pivots for threat intelligence, endpoint hunting and detection rules;
not a risk on their own.

Severity: info.

FP: not applicable (info); paths and hashes in documentation text are
reported as well.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from itertools import zip_longest
from typing import Final

from malscope.checks.gen._base import finish
from malscope.checks.gen._regex import Pat
from malscope.checks.gen._text import Hit, hit_evidence, search_all, text_index
from malscope.checks.str import _patterns as sp
from malscope.checks.str._common import hash_indicator
from malscope.checks.str.str_021_pdb_path import mask_user
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import ScoreCategory, Severity
from malscope.core.modelkeys import TEXT
from malscope.core.models import MAX_EVIDENCE_ITEMS, Evidence

#: Windows locations worth reporting even without a file extension.
_USER_WRITABLE: Final = (
    "\\appdata\\",
    "\\temp\\",
    "\\tmp\\",
    "\\programdata\\",
    "\\users\\public\\",
    "\\startup\\",
    "\\windows\\tasks\\",
    "%appdata%",
    "%localappdata%",
    "%temp%",
    "%tmp%",
    "%programdata%",
    "%public%",
    "%userprofile%",
    "$env:temp",
    "$env:tmp",
    "$env:appdata",
    "$env:localappdata",
    "$env:programdata",
    "$env:public",
    "$env:userprofile",
)
#: System locations that are context, not indicators (unless user-writable above).
_SYSTEM_PREFIXES: Final = ("c:\\windows\\", "c:\\program files", "%windir%", "%systemroot%")
_EXT: Final = re.compile(r"\.[a-z0-9]{1,8}$", re.IGNORECASE)
_DOUBLE_BS: Final = re.compile(r"\\{2,}")
_TRAIL: Final = ".,;:)]}'\" "


def _structural_hex(text: str, start: int, end: int) -> bool:
    """True for format-internal identifiers, not file hashes.

    PDF hex strings (``/ID [<...><...>]``) and names (``/DocChecksum /...``),
    XMP ``uuid:`` identifiers and GUID-like ``{...}`` values.
    """
    before = text[max(0, start - 5) : start]
    after = text[end : end + 1]
    return before.endswith(("<", "/", "{")) or before.lower().endswith("uuid:") or after == ">"


def registry_indicator(value: str) -> str | None:
    """Normalised registry key (collapsed backslashes) or ``None`` for a bare hive."""
    key = _DOUBLE_BS.sub(r"\\", value).rstrip(_TRAIL + "\\")
    return key if "\\" in key else None


def windows_path_indicator(value: str) -> str | None:
    """User-masked Windows path when it is an indicator (see module docstring)."""
    path = _DOUBLE_BS.sub(r"\\", value).rstrip(_TRAIL)
    low = path.lower()
    if path.count("\\") < 1 or low.endswith(":"):
        return None
    writable = any(w in low for w in _USER_WRITABLE)
    if not writable and low.startswith(_SYSTEM_PREFIXES):
        return None
    if not writable and not _EXT.search(path):
        return None
    return path if "\\users\\public\\" in low else mask_user(path)


def unix_path_indicator(value: str) -> str | None:
    """Unix/macOS path with at least one component below the prefix, else ``None``."""
    path = value.rstrip(_TRAIL)
    if path.count("/") >= 2 or (path.startswith("~/.") and len(path) >= 6):
        return path
    return None


@check(
    id="STR-027",
    title="Host indicators (file hash, registry key, file path, mutex)",
    description=(
        "Host-based indicators found in the artifact's text view: file hashes, registry keys, "
        "file paths in user-writable locations and named mutexes (CL 3.5, 7.1)."
    ),
    recommendation="Use the indicators for endpoint hunting and threat intelligence pivots.",
    applies_to=("*",),
    default_severity=Severity.INFO,
    score_category=ScoreCategory.META,
    models=(TEXT,),
    checklist_ref="3.5, 7.1",
)
def str_host_iocs(ctx: CheckContext) -> CheckOutcome:
    """Extract hash, registry, path and mutex IOCs (kinds interleaved)."""
    idx = text_index(ctx.model(TEXT))

    def collect(
        kind: str, pats: tuple[Pat, ...], norm: Callable[[str], str | None]
    ) -> list[Evidence]:
        out: list[Evidence] = []
        seen: set[str] = set()
        for h in search_all(idx, pats, ctx):
            if kind == "hash" and _structural_hex(idx.text, h.pos, h.end):
                continue
            value = norm(h.value)
            if value is None or value in seen:
                continue
            seen.add(value)
            out.append(hit_evidence(idx, Hit(f"ioc.{kind}", value, h.pos, h.end), ctx, value=value))
        return out

    per_kind = (
        collect("hash", (sp.FILE_HASH,), hash_indicator),
        collect("registry", (sp.REGISTRY_KEY,), registry_indicator),
        collect("path", (sp.WIN_PATH,), windows_path_indicator),
        collect("path", (sp.UNIX_PATH,), unix_path_indicator),
        collect("mutex", (sp.MUTEX,), lambda v: v.rstrip(".,;:'\" ")),
    )
    # Round-robin selection so every kind survives the evidence cap; ``finish``
    # then orders the selected items by offset.
    picked = [e for group in zip_longest(*per_kind) for e in group if e is not None]
    total = len(picked)
    metrics = {"patterns_evaluated": 5}
    if total > MAX_EVIDENCE_ITEMS:
        metrics["indicators_total"] = total
    return finish(picked[:MAX_EVIDENCE_ITEMS], metrics=metrics)
