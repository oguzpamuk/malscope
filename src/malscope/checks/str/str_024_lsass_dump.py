r"""STR-024: LSASS dump / credential theft tool traces (catalog 8.2).

What: ``comsvcs(.dll) #24|MiniDump``, ``procdump(64) ... -ma ... lsass``,
``sekurlsa::``, ``lsadump::``, ``kerberos::golden``, ``reg save
hklm\sam|security|system``, ``ntdsutil ... "ifm"``, and ``\lsass.exe`` together
with ``MiniDumpWriteDump`` in the same artifact.

Why: direct credential theft capability; not seen in legitimate end-user
software (CL 6.9 CP-5).

Severity: high. SCR-015 suppresses it for scripts.

FP: low (security/forensic tools).
"""

from __future__ import annotations

from malscope.checks.gen._base import finish
from malscope.checks.gen._text import hit_evidence, search_all, text_index
from malscope.checks.str import _patterns as sp
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import ScoreCategory, Severity
from malscope.core.modelkeys import TEXT


@check(
    id="STR-024",
    title="LSASS dumping or credential theft tool traces",
    description=(
        "Commands or tool strings that dump LSASS memory, registry hives or NTDS indicate "
        "OS credential dumping (CL 6.9 CP-5)."
    ),
    recommendation="Assume credential exposure if executed; reset privileged credentials.",
    applies_to=("*",),
    default_severity=Severity.HIGH,
    score_category=ScoreCategory.CAPABILITY,
    rule_ref="11.3/capability/credential_theft",
    dedup_key="credential_theft",
    attack=("T1003.001", "T1003.002"),
    models=(TEXT,),
    checklist_ref="6.9 CP-5",
)
def str_lsass_dump(ctx: CheckContext) -> CheckOutcome:
    """Hit on dumping commands or the lsass + MiniDumpWriteDump pair."""
    idx = text_index(ctx.model(TEXT))
    hits = list(search_all(idx, sp.LSASS, ctx))
    lsass = list(search_all(idx, (sp.LSASS_PAIR[0],), ctx))
    dump = list(search_all(idx, (sp.LSASS_PAIR[1],), ctx)) if lsass else []
    if lsass and dump:
        hits.extend(lsass + dump)
    return finish(hit_evidence(idx, h, ctx) for h in hits)
