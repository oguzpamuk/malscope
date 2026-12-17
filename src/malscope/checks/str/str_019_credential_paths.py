r"""STR-019: Credential / browser / wallet data paths (catalog 8.2).

What: target groups - browser (``\User Data\Default\Login Data|Cookies|Web
Data``, ``Local State``, ``logins.json``, ``key3/4.db``, ``cookies.sqlite``),
wallet (``wallet.dat``, Exodus, Electrum, Atomic, MetaMask extension id,
Ethereum keystore), messaging (Telegram ``tdata``, Discord leveldb) and
clients (FileZilla ``recentservers.xml``, Thunderbird profiles, ``.ssh\id_rsa``,
macOS Keychains, ``security find-generic-password``).

Why: stealer profile. A single target (e.g. only ``Cookies``) appears in
legitimate software; several groups together are a strong indicator
(CL 6.9 CP-5, 4.4).

Severity: medium; high with >= 3 distinct target groups (``min_groups``).

FP: medium (browser backup/migration tools, password managers).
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
    id="STR-019",
    title="Credential, browser or wallet data paths",
    description=(
        "Paths of browser credential stores, crypto wallets, messenger sessions or client "
        "credential files indicate credential-stealing capability (CL 6.9 CP-5, 4.4)."
    ),
    recommendation="Assume credential theft capability; plan credential rotation if executed.",
    applies_to=("*",),
    default_severity=Severity.MEDIUM,
    score_category=ScoreCategory.CAPABILITY,
    rule_ref="11.3/capability/credential_theft",
    dedup_key="credential_theft",
    attack=("T1555.003", "T1552.001", "T1005"),
    models=(TEXT,),
    checklist_ref="6.9 CP-5, 4.4",
    params={"min_groups": 3},
)
def str_credential_paths(ctx: CheckContext) -> CheckOutcome:
    """Hit on credential paths; escalate when several target groups appear."""
    idx = text_index(ctx.model(TEXT))
    groups: set[str] = set()
    tagged = []
    for group, pat in sp.CRED_GROUPS.items():
        for h in search_all(idx, (pat,), ctx):
            groups.add(group)
            tagged.append(h)
    escalate = len(groups) >= ctx.param("min_groups", 3)
    return finish(
        (hit_evidence(idx, h, ctx, raises=escalate) for h in tagged),
        severity=Severity.HIGH if escalate else None,
        reason=(
            f"{len(groups)} credential target groups ({', '.join(sorted(groups))})"
            if escalate
            else None
        ),
    )
