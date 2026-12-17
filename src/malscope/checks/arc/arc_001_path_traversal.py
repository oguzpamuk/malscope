r"""ARC-001: Path traversal, absolute path or special entry (catalog 8.13).

What/why: an entry name (``/`` and ``\\`` both separators) with a ``..``
component, a leading separator, a drive letter, a NUL byte, an NTFS ADS
``name:stream``, or a symlink/hardlink/special entry writes outside the
extraction directory (WinRAR CVE-2025-8088/6218 class). Legitimate archives do
not contain ``..``.

Severity: high; critical when the traversal targets the Startup folder or an
``.exe/.lnk/.bat/.vbs/.hta`` file. Base selection: when the only hits are
symlinks whose target stays inside the archive, medium.

FP: low - Unix TARs with internal symlinks (medium base).
"""

from __future__ import annotations

from malscope.checks.arc import _common as ac
from malscope.checks.arc import _patterns as pt
from malscope.checks.scr import _common as cm
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import ScoreCategory, Severity
from malscope.core.modelkeys import ARCHIVE
from malscope.core.parsed import ArchiveEntry


def _escapes(path: str) -> bool:
    depth = 0
    for part in ac.norm_path(path).split("/"):
        if part == "..":
            depth -= 1
            if depth < 0:
                return True
        elif part not in ("", "."):
            depth += 1
    return False


def _reasons(entry: ArchiveEntry) -> list[str]:
    name = entry.name_display
    path = ac.norm_path(name)
    out = []
    if ".." in path.split("/"):
        out.append("dot-dot component")
    if path.startswith("/"):
        out.append("absolute path")
    if pt.DRIVE_LETTER.match(name):
        out.append("drive letter")
    if "\x00" in name or "\\x00" in name:
        out.append("NUL byte")
    if ":" in (name[2:] if pt.DRIVE_LETTER.match(name) else name):
        out.append("NTFS alternate data stream")
    if entry.is_symlink:
        out.append(f"symlink -> {entry.link_target!r}")
    if entry.is_hardlink:
        out.append(f"hardlink -> {entry.link_target!r}")
    if entry.is_special:
        out.append("special file")
    return out


@check(
    id="ARC-001",
    slug="ARCHIVE.ENTRY.PATH_TRAVERSAL",
    title="Archive entry with path traversal, absolute path or special type",
    description=(
        "An entry name escapes the extraction directory (.., absolute path, drive letter, "
        "NUL, ADS) or the entry is a link/special file. Critical when it targets the Startup "
        "folder or an executable. CL 4.12."
    ),
    recommendation="Never extract with a standard tool; review the target path of each entry.",
    applies_to=("archive", "diskimage"),
    default_severity=Severity.HIGH,
    score_category=ScoreCategory.DELIVERY,
    dedup_key="archive_exploit",
    rule_ref="11.3/delivery/archive_exploit",
    attack=("T1203", "T1547.001"),
    models=(ARCHIVE,),
    checklist_ref="4.12",
)
def arc_path_traversal(ctx: CheckContext) -> CheckOutcome:
    """Flag escaping/special entries and grade by target."""
    listing = ctx.model(ARCHIVE)
    evidence = []
    critical = False
    only_internal_links = True
    for entry in listing.entries:
        reasons = _reasons(entry)
        if not reasons:
            continue
        name = entry.name_display.replace("/", "\\")
        target_exec = (cm.ext_of(name) or "") in pt.TRAVERSAL_EXEC_EXT
        bad = any(r in ("dot-dot component", "absolute path", "drive letter") for r in reasons)
        crit = bad and (bool(pt.STARTUP_PATH.search(name)) or target_exec)
        critical |= crit
        link_ok = (
            entry.is_symlink
            and len(reasons) == 1
            and entry.link_target is not None
            and not ac.norm_path(entry.link_target).startswith("/")
            and not pt.DRIVE_LETTER.match(entry.link_target)
            and not _escapes(
                ac.norm_path(entry.name_display).rsplit("/", 1)[0] + "/" + entry.link_target
            )
        )
        only_internal_links &= link_ok
        evidence.append(ac.entry_evidence(entry, listing.format, "; ".join(reasons), raises=crit))
    if not evidence:
        return CheckOutcome.passed()
    if critical:
        return cm.outcome(
            evidence,
            default=Severity.HIGH,
            severity=Severity.CRITICAL,
            reason="traversal targets the Startup folder or an executable file",
        )
    if only_internal_links:
        return cm.outcome(
            evidence,
            default=Severity.HIGH,
            severity=Severity.MEDIUM,
            reason="only symlinks whose target stays inside the archive (base selection)",
        )
    return cm.outcome(evidence, default=Severity.HIGH)
