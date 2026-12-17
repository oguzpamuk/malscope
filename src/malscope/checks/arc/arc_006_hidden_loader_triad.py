"""ARC-006: Hidden file + visible shortcut/executable (container triad) (catalog 8.13).

What/why: >= 1 hidden entry (ISO/Joliet/UDF hidden flag, ZIP DOS hidden/system
attribute as reported in ``ArchiveEntry.hidden``, or a Unix dot-name outside
``__MACOSX``) and >= 1 visible ``.lnk/.exe/.bat/.js/.vbs/.cmd`` in the same
container. A hidden DLL/EXE/script is described as "LNK -> hidden loader".
Classic Qakbot/IcedID/BumbleBee delivery.

Severity: high.

FP: low.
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


def _hidden(e: ArchiveEntry) -> bool:
    path = ac.norm_path(e.name_display)
    if path.startswith("__MACOSX/") or "/__MACOSX/" in path:
        return False
    return e.hidden or cm.basename(path).startswith(".")


@check(
    id="ARC-006",
    slug="ARC.CONTENT.HIDDEN_LOADER",
    title="Hidden file next to a visible shortcut/executable",
    description=(
        "The container combines hidden entries with a visible launcher (.lnk/.exe/.bat/.js/"
        ".vbs/.cmd), the classic 'shortcut starts hidden loader' delivery layout. CL 4.11."
    ),
    recommendation="Analyse the hidden entries; they are usually the real payload.",
    applies_to=("iso", "img", "vhd", "vhdx", "zip"),
    default_severity=Severity.HIGH,
    score_category=ScoreCategory.DELIVERY,
    rule_ref="11.3/delivery/container_executable",
    dedup_key="container_exec",
    attack=("T1564.001", "T1574.001"),
    models=(ARCHIVE,),
    checklist_ref="4.11",
)
def arc_hidden_loader_triad(ctx: CheckContext) -> CheckOutcome:
    """Hidden entries + visible launcher."""
    listing = ctx.model(ARCHIVE)
    entries = ac.files(listing.entries)
    hidden = [e for e in entries if _hidden(e)]
    visible = [
        e
        for e in entries
        if not _hidden(e) and (cm.ext_of(e.name_display) or "") in pt.LAUNCHER_EXT
    ]
    if not hidden or not visible:
        return CheckOutcome.passed()
    loader = any((cm.ext_of(e.name_display) or "") in pt.LOADER_EXT for e in hidden)
    evidence = [ac.entry_evidence(e, listing.format, "hidden") for e in hidden[:10]]
    evidence += [ac.entry_evidence(e, listing.format, "visible launcher") for e in visible[:8]]
    return cm.outcome(
        evidence,
        default=Severity.HIGH,
        detail="Pattern: shortcut/launcher -> hidden loader." if loader else None,
    )
