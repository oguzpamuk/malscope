"""SCR-014: Environment / sandbox checks - execution guardrails (catalog 8.12).

What/why: WMI hardware queries (``Win32_ComputerSystem`` model/memory,
``Win32_BIOS``, core count), domain/user comparisons, ``PartOfDomain``, video
controller queries, long sleeps (``Start-Sleep``, ``WScript.Sleep``,
``timeout /t``, ``ping -n``), geo-IP services, culture checks and STR-017 VM
artefact strings (counted here in script context).

Severity: low; medium when >= 3 distinct checks are present.

FP: medium - inventory scripts.
"""

from __future__ import annotations

from malscope.checks.scr import _common as cm
from malscope.checks.scr import _patterns as pt
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import ScoreCategory, Severity
from malscope.core.modelkeys import SCRIPT


@check(
    id="SCR-014",
    slug="SCR.EVASION.ENVIRONMENT_CHECK",
    title="Environment / sandbox checks (execution guardrails)",
    description=(
        "The script inspects its environment (hardware, domain, user, VM artefacts, geo-IP, "
        "locale) or delays execution with long sleeps. Escalated when three or more distinct "
        "checks are present. CL 4.5."
    ),
    recommendation=(
        "Note the guardrail conditions; dynamic analysis may need a matching environment."
    ),
    applies_to=("script_real", "cmdline", "html_script"),
    default_severity=Severity.LOW,
    score_category=ScoreCategory.CAPABILITY,
    rule_ref="11.3/capability/anti_analysis",
    dedup_key="anti_analysis",
    suppresses=("STR-017",),
    attack=("T1497", "T1480"),
    models=(SCRIPT,),
    checklist_ref="4.5",
)
def scr_env_checks(ctx: CheckContext) -> CheckOutcome:
    """Collect environment checks; >= 3 distinct pattern ids escalate."""
    matches, raw = cm.scan_script(ctx, pt.ENV_CHECKS)
    kinds = {m.pattern_id for m in matches}
    esc = len(kinds) >= 3
    evidence = [cm.match_evidence(ctx, m, raw, raises=esc) for m in cm.dedupe(matches)]
    return cm.outcome(
        evidence,
        default=Severity.LOW,
        severity=Severity.MEDIUM if esc else None,
        reason=f"{len(kinds)} distinct environment checks" if esc else None,
        patterns_evaluated=len(pt.ENV_CHECKS),
    )
