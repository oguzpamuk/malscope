"""ARC-002: Same name as file and folder / trailing space (CVE-2023-38831 class) (catalog 8.13).

What/why: a file entry ``X `` (trailing space or dot) next to a folder ``X /``
holding ``X .cmd``/``.bat``/``.exe``/``.ps1`` ...; more generally the same name
(trailing spaces/dots trimmed) existing both as a file and as a folder. This is
the known WinRAR exploit structure; it never occurs in legitimate archives.

Severity: critical - known exploit structure (catalog 2 rule b).

FP: very low.
"""

from __future__ import annotations

from malscope.checks.arc import _common as ac
from malscope.checks.scr import _common as cm
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import ScoreCategory, Severity
from malscope.core.modelkeys import ARCHIVE


def _trim(part: str) -> str:
    return part.rstrip(" .").lower()


@check(
    id="ARC-002",
    slug="ARC.ENTRY.FILE_FOLDER_COLLISION",
    title="Same name used as file and folder (CVE-2023-38831 class)",
    description=(
        "The archive holds a file and a folder with the same name once trailing spaces/dots "
        "are trimmed (e.g. 'a.pdf ' and 'a.pdf /a.pdf .cmd'), the WinRAR CVE-2023-38831 "
        "structure. CL 4.12."
    ),
    recommendation="Treat as exploit attempt; list the executable inside the colliding folder.",
    applies_to=("zip", "rar"),
    default_severity=Severity.CRITICAL,
    score_category=ScoreCategory.DELIVERY,
    dedup_key="archive_exploit",
    attack=("T1203",),
    models=(ARCHIVE,),
    checklist_ref="4.12",
)
def arc_name_collision(ctx: CheckContext) -> CheckOutcome:
    """Find trimmed names present both as file and as folder."""
    listing = ctx.model(ARCHIVE)
    folders: dict[str, list[str]] = {}
    for e in listing.entries:
        parts = ac.norm_path(e.name_display).rstrip("/").split("/")
        upto = parts if e.is_dir else parts[:-1]
        for i in range(len(upto)):
            key = "/".join(_trim(p) for p in upto[: i + 1])
            folders.setdefault(key, [])
            if not e.is_dir and i == len(upto) - 1:
                folders[key].append(e.name_display)
    evidence = []
    for e in ac.files(listing.entries):
        key = "/".join(_trim(p) for p in ac.norm_path(e.name_display).split("/"))
        if key in folders:
            inside = [n for n in folders[key] if cm.is_exec_name(n)]
            note = "file and folder share the trimmed name"
            if inside:
                note += f"; executable inside: {inside[0]!r}"
            evidence.append(ac.entry_evidence(e, listing.format, note))
    return cm.outcome(evidence, default=Severity.CRITICAL)
