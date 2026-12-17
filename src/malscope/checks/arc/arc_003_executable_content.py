"""ARC-003: Executable content in an archive or disk image (catalog 8.13).

What/why: an entry extension in ``EXEC_EXT`` or an extracted child whose real
type is in ``EXEC_TYPES``. Archives and disk images carry executables past
Mark-of-the-Web and gateways (CL 11.3 delivery signal).

Severity: medium; high when the container has <= 3 file entries (single
executable delivery) or is a disk image (ISO/IMG/VHD are delivery containers).

FP: medium - software distribution archives (large multi-file archives stay medium).
"""

from __future__ import annotations

from dataclasses import replace

from malscope.checks.arc import _common as ac
from malscope.checks.scr import _common as cm
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import ScoreCategory, Severity
from malscope.core.filetypes import EXEC_TYPES, GROUPS, FileType
from malscope.core.modelkeys import ARCHIVE
from malscope.core.models import Evidence


@check(
    id="ARC-003",
    slug="ARC.CONTENT.EXECUTABLE",
    title="Executable content inside archive/disk image",
    description=(
        "The container holds executable entries (by extension or by the real type of the "
        "extracted child). Escalated for small archives (<= 3 files) and disk images. "
        "CL 4.11, 4.12, 11.3."
    ),
    recommendation="Analyse the executable children; disk images are a common MOTW bypass.",
    applies_to=("archive", "diskimage"),
    default_severity=Severity.MEDIUM,
    score_category=ScoreCategory.DELIVERY,
    rule_ref="11.3/delivery/container_executable",
    dedup_key="container_exec",
    # ANL-30: T1553.005 (MOTW bypass) only for containers that drop the mark; added
    # per hit for disk images and 7z/RAR, never for ZIP (Windows propagates MOTW).
    attack=("T1204.002",),
    models=(ARCHIVE,),
    checklist_ref="4.11, 4.12, 11.3",
    params={"max_entries_for_high": 3},
)
def arc_executable_content(ctx: CheckContext) -> CheckOutcome:
    """Executable entries/children; small archive or disk image escalates."""
    listing = ctx.model(ARCHIVE)
    evidence: list[Evidence] = []
    exec_names: set[str] = set()
    for e in ac.files(listing.entries):
        if cm.is_exec_name(e.name_display):
            exec_names.add(e.name_display)
            evidence.append(
                ac.entry_evidence(e, listing.format, f"ext={cm.ext_of(e.name_display)}")
            )
    for child in ctx.children:
        if child.real_type in EXEC_TYPES and child.name_display not in exec_names:
            evidence.append(cm.child_evidence(child))
    if not evidence:
        return CheckOutcome.passed()
    n_files = len(ac.files(listing.entries)) if not listing.truncated else listing.entries_total
    disk = listing.format in GROUPS["diskimage"] or ctx.real_type in GROUPS["diskimage"]
    small = n_files <= ctx.param("max_entries_for_high", 3)
    reason = None
    if disk:
        reason = "disk image delivery container"
    elif small:
        reason = f"single-executable delivery ({n_files} file entries)"
    out = cm.outcome(
        [*evidence, cm.metric_evidence(f"file_entries={n_files}", raises=reason is not None)],
        default=Severity.MEDIUM,
        severity=Severity.HIGH if reason else None,
        reason=reason,
    )
    if out.drafts and (disk or ctx.real_type in MOTW_LESS or listing.format in MOTW_LESS):
        out = replace(out, drafts=(replace(out.drafts[0], extra_attack=(MOTW_BYPASS,)),))
    return out


#: ATT&CK id of Mark-of-the-Web bypass.
MOTW_BYPASS = "T1553.005"
#: Archive formats whose extraction does not propagate MOTW (disk images handled apart).
MOTW_LESS = frozenset({FileType.RAR, FileType.SEVEN_Z})
