r"""ARC family helpers: entry locations and file-name deception rules (GEN-002..005 logic)."""

from __future__ import annotations

import unicodedata
from dataclasses import dataclass

from malscope.checks.arc import _patterns as pt
from malscope.checks.scr import _common as cm
from malscope.core.enums import EvidenceForm, EvidenceKind, LocationKind, Severity
from malscope.core.filetypes import GROUPS, FileType
from malscope.core.models import Evidence, Location
from malscope.core.parsed import ArchiveEntry


def entry_location(entry: ArchiveEntry, fmt: FileType) -> Location:
    """Location of an entry inside its container."""
    kind = (
        LocationKind.DISK_IMAGE_ENTRY if fmt in GROUPS["diskimage"] else LocationKind.ARCHIVE_ENTRY
    )
    return Location(kind=kind, path=entry.name_display, offset=entry.header_offset)


def entry_evidence(
    entry: ArchiveEntry, fmt: FileType, note: str = "", *, raises: bool = False
) -> Evidence:
    """Structural evidence naming an entry (``repr`` form keeps odd characters visible)."""
    return Evidence(
        form=EvidenceForm.FIELD,
        value=f"entry={entry.name_display!r}" + (f" {note}" if note else ""),
        kind=EvidenceKind.STATIC_STRUCTURE,
        location=entry_location(entry, fmt),
        raises_severity=raises,
    )


def files(entries: tuple[ArchiveEntry, ...]) -> list[ArchiveEntry]:
    """Non-directory entries."""
    return [e for e in entries if not e.is_dir]


def norm_path(name: str) -> str:
    r"""Name with ``\\`` converted to ``/`` (both are separators for checks)."""
    return name.replace("\\", "/")


@dataclass(frozen=True, slots=True)
class NameIssue:
    """One deceptive-name rule hit (GEN-002..005 semantics applied to entry names)."""

    rule: str
    severity: Severity
    detail: str


_CONFUSABLE_SCRIPTS = ("CYRILLIC", "GREEK", "FULLWIDTH", "ARMENIAN")


def _script(ch: str) -> str:
    try:
        name = unicodedata.name(ch)
    except ValueError:
        return "UNKNOWN"
    return name.split(" ", 1)[0]


def name_issues(name: str) -> list[NameIssue]:
    """Apply GEN-002 (double ext), GEN-003 (bidi), GEN-004 (padding), GEN-005 (homoglyph)."""
    base = cm.basename(norm_path(name))[:1024]
    out: list[NameIssue] = []
    if m := pt.DOUBLE_EXT.search(base):
        doc, ext = m.group("doc").lower(), m.group("ext").lower()
        if ext != doc and (doc, ext) not in pt.DOUBLE_EXT_ALLOW:
            sev = Severity.HIGH if "." + ext in cm.EXEC_EXT else Severity.MEDIUM
            out.append(NameIssue("GEN-002 double extension", sev, f".{doc}.{ext}"))
    bidi = sorted({ord(ch) for ch in base if ord(ch) in pt.BIDI})
    if bidi:
        sev = Severity.MEDIUM if bidi == [pt.RLM] else Severity.HIGH
        out.append(
            NameIssue("GEN-003 bidi/invisible", sev, " ".join(f"\\u{{{c:04X}}}" for c in bidi))
        )
    if m := pt.PADDING.search(base):
        sev = Severity.HIGH if "." + m.group("ext").lower() in cm.EXEC_EXT else Severity.MEDIUM
        out.append(NameIssue("GEN-004 padding", sev, f"padding before .{m.group('ext')}"))
    ext = base.rsplit(".", 1)[-1] if "." in base else ""
    odd = [ch for ch in ext if not ch.isascii() and _script(ch) in _CONFUSABLE_SCRIPTS]
    mixed = any(
        {_script(ch) for ch in word if ch.isalpha()} >= {"LATIN"}
        and {_script(ch) for ch in word if ch.isalpha()} & set(_CONFUSABLE_SCRIPTS)
        for word in base.replace(".", " ").split()
    )
    if odd or mixed:
        norm = unicodedata.normalize("NFKC", ext).lower()
        note = f"extension={ext!r} nfkc=.{norm}" + (
            " (EXEC_EXT)" if "." + norm in cm.EXEC_EXT else ""
        )
        out.append(NameIssue("GEN-005 homoglyph/mixed script", Severity.MEDIUM, note))
    return out
