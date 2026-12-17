"""ARC-008: Deceptive entry name (double extension / RTLO / padding / homoglyph) (catalog 8.13).

What/why: GEN-002..005 rules applied to container entry names, including
entries not extracted (encrypted or limited) - the only visibility for them.
Entries that were extracted as children are skipped (GEN-002..005 run on the
child itself; no double counting).

Severity: the highest triggered sub-rule (GEN-002/004 high with an
``EXEC_EXT`` extension, GEN-003 high except RLM-only, otherwise medium). The
registered base is medium.

FP: as GEN-002..005 (low).
"""

from __future__ import annotations

from malscope.checks.arc import _common as ac
from malscope.checks.scr import _common as cm
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import ScoreCategory, Severity
from malscope.core.modelkeys import ARCHIVE


@check(
    id="ARC-008",
    slug="ARC.ENTRY.NAME_DECEPTION",
    title="Deceptive file name inside a container",
    description=(
        "A container entry name uses a double extension, bidi/invisible characters, "
        "whitespace padding or homoglyph extension (GEN-002..005 rules applied to entry "
        "names, including unextracted entries). CL 4.12."
    ),
    recommendation="Compare the displayed and real extension; analyse the entry content.",
    applies_to=("archive", "diskimage"),
    default_severity=Severity.MEDIUM,
    score_category=ScoreCategory.DELIVERY,
    rule_ref="11.3/delivery/double_ext_rtlo_icon",
    attack=("T1036.007", "T1036.002"),
    models=(ARCHIVE,),
    checklist_ref="4.12",
)
def arc_entry_name_deception(ctx: CheckContext) -> CheckOutcome:
    """Apply name rules to entries that were not extracted as children."""
    listing = ctx.model(ARCHIVE)
    extracted = {c.name_display for c in ctx.children}
    extracted |= {cm.basename(c.name_display) for c in ctx.children}
    evidence = []
    best = Severity.MEDIUM
    rules: list[str] = []
    for e in ac.files(listing.entries):
        if e.name_display in extracted or cm.basename(ac.norm_path(e.name_display)) in extracted:
            continue
        for issue in ac.name_issues(e.name_display):
            best = Severity.max_of(best, issue.severity)
            rules.append(issue.rule)
            evidence.append(
                ac.entry_evidence(
                    e,
                    listing.format,
                    f"{issue.rule}: {issue.detail}",
                    raises=issue.severity is Severity.HIGH,
                )
            )
    return cm.outcome(
        evidence,
        default=Severity.MEDIUM,
        severity=best,
        reason="highest triggered name rule is high" if best is Severity.HIGH else None,
    )
