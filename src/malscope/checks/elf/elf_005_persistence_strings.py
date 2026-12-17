"""ELF-005: Persistence and system modification strings (catalog 8.5).

What: ``/etc/cron.``, ``/var/spool/cron``, ``crontab -``,
``/etc/systemd/system/<x>.service``, ``systemctl enable``, ``/etc/rc.local``,
``/etc/init.d/``, ``.bashrc``, ``.profile``, ``authorized_keys``,
``chattr +i``, ``/etc/ld.so.preload``. At least two distinct indicators are
required. STR-015 matches inside the same strings are added with identical
values so the STR finding is suppressed.

Why: persistence capability (CL 4.3).

Severity: medium.

FP: medium (system tools, package managers).

Suppresses: STR-015 (same string).
"""

from __future__ import annotations

from malscope.checks.elf._patterns import PERSIST
from malscope.checks.gen._base import finish
from malscope.checks.gen._text import hit_evidence, search_all, text_index
from malscope.checks.str._patterns import PERSIST_NIX
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import ScoreCategory, Severity
from malscope.core.modelkeys import TEXT


@check(
    id="ELF-005",
    title="Linux persistence and system modification strings",
    description=(
        "Several cron/systemd/init/shell-profile/SSH persistence locations are "
        "referenced (CL 4.3)."
    ),
    recommendation="Check the referenced locations on affected hosts.",
    applies_to=("elf",),
    default_severity=Severity.MEDIUM,
    score_category=ScoreCategory.CAPABILITY,
    rule_ref="11.3/capability/persistence",
    dedup_key="persistence",
    suppresses=("STR-015",),
    attack=("T1053.003", "T1543.002", "T1098.004"),
    models=(TEXT,),
    checklist_ref="4.3",
    params={"min_distinct": 2},
)
def elf_persistence_strings(ctx: CheckContext) -> CheckOutcome:
    """Hit on >= 2 distinct persistence indicators."""
    idx = text_index(ctx.model(TEXT))
    hits = list(search_all(idx, PERSIST, ctx))
    if len({h.pattern_id for h in hits}) < ctx.param("min_distinct", 2):
        return CheckOutcome.passed()
    evidence = [hit_evidence(idx, h, ctx) for h in hits]
    spans = [(h.pos - 64, h.end + 64) for h in hits]
    evidence += [
        hit_evidence(idx, h, ctx)
        for h in search_all(idx, PERSIST_NIX, ctx)
        if any(a <= h.pos < b for a, b in spans)
    ]
    return finish(evidence)
