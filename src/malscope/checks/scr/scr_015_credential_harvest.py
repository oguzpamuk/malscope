r"""SCR-015: Credential harvesting in script (catalog 8.12, CL 6.9 CP-5).

What/why: STR-024 credential-dumping traces (comsvcs MiniDump, procdump
lsass, mimikatz modules, ``reg save hklm\\sam``, ntdsutil ifm), fake
``Get-Credential -Message`` prompts with ``GetNetworkCredential().Password``,
``CredentialPicker``, ``PasswordVault``, ``cmdkey /list``, ``vaultcmd``, and
browser/wallet data paths (STR-019) together with a copy command in the same
script.

Severity: high - direct credential theft capability.

FP: low - forensic / security tooling.
"""

from __future__ import annotations

from malscope.checks.scr import _common as cm
from malscope.checks.scr import _patterns as pt
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import ScoreCategory, Severity
from malscope.core.modelkeys import SCRIPT


@check(
    id="SCR-015",
    slug="SCR.CREDENTIAL.HARVEST",
    title="Credential harvesting in script",
    description=(
        "The script dumps or collects credentials (LSASS dump, mimikatz, SAM save, fake "
        "credential prompt, vault access) or copies browser/wallet credential stores. "
        "CL 4.5, 6.9 CP-5."
    ),
    recommendation="Assume credential exposure on hosts where it ran; collect exfil indicators.",
    applies_to=("script_real", "cmdline"),
    default_severity=Severity.HIGH,
    score_category=ScoreCategory.CAPABILITY,
    rule_ref="11.3/capability/credential_theft",
    dedup_key="credential_theft",
    suppresses=("STR-024", "STR-019"),
    attack=("T1003", "T1555", "T1056.002"),
    models=(SCRIPT,),
    checklist_ref="4.5, 6.9 CP-5",
)
def scr_credential_harvest(ctx: CheckContext) -> CheckOutcome:
    """Collect credential access patterns and browser-path + copy combinations."""
    matches, raw = cm.scan_script(ctx, pt.CREDENTIALS)
    text = cm.bounded(raw)
    prompt = pt.CRED_GETCREDENTIAL.search(text)
    if prompt and any(m.pattern_id == "SCR_CRED_GETCRED" for m in matches):
        matches.append(cm.Match("SCR_CRED_FAKE_PROMPT", prompt.group(0), prompt.start()))
    path, copy = pt.BROWSER_PATHS.search(text), pt.COPY_CMD.search(text)
    if path and copy:
        matches.append(cm.Match("SCR_CRED_BROWSER_PATH", path.group(0), path.start()))
        matches.append(cm.Match("SCR_CRED_COPY", copy.group(0), copy.start()))
    evidence = [cm.match_evidence(ctx, m, raw) for m in cm.dedupe(matches)]
    return cm.outcome(evidence, default=Severity.HIGH, patterns_evaluated=len(pt.CREDENTIALS) + 3)
