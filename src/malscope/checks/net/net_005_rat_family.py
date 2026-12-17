"""NET-005: Known RAT / stealer namespaces and strings (catalog 8.4).

What: TypeDef namespaces/names, TypeRefs and ``#US`` strings are matched
against family rules (all terms of a rule required): ``AsyncRAT``;
``Client.Connection.ClientSocket`` + ``Pastebin``; ``Quasar.Client``;
``xClient.Core``; ``DcRat``; ``XWorm``; ``VenomRAT``; RedLine (``ScanningArgs``
+ ``Entity<n>``); AgentTesla (``PW_*`` + ``SMTP_*`` config fields);
``Stub.Settings`` + ``Aes256`` + ``Por_ts``; ``MasterKey`` + ``Certificate`` +
``Serversignature`` (AsyncRAT-derived config). The list lives in
``checks/net/_common.py`` (catalog: ``patterns/dotnet_families.yaml``).

Why: constant names inherited from open-source RAT code identify the family -
not the actor (CL 8.1 SIM-8, 4.2).

Severity: high.

FP: low (research/training projects may contain these names).
"""

from __future__ import annotations

from malscope.checks.gen._base import ev, finish
from malscope.checks.net._common import FAMILY_RULES, names_of
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import EvidenceForm, EvidenceKind, ScoreCategory, Severity
from malscope.core.modelkeys import DOTNET


@check(
    id="NET-005",
    title="Known .NET RAT or stealer family names",
    description=(
        "Namespaces, type names or user strings match a known open-source RAT/stealer "
        "family (family, not actor attribution; CL 4.2)."
    ),
    recommendation="Extract the family configuration (C2, keys) with a family-specific extractor.",
    applies_to=("dotnet",),
    default_severity=Severity.HIGH,
    score_category=ScoreCategory.CAPABILITY,
    rule_ref="11.3/capability/credential_theft",
    dedup_key="rat_family",
    attack=("T1219", "T1555"),
    models=(DOTNET,),
    checklist_ref="4.2",
)
def net_rat_family(ctx: CheckContext) -> CheckOutcome:
    """Hit on any fully satisfied family rule."""
    model = ctx.model(DOTNET)
    corpus = "\n".join([*names_of(model), *model.user_strings])[:8_000_000]
    evidence = []
    for family, regexes in FAMILY_RULES:
        matches = [r.search(corpus) for r in regexes]
        if all(matches):
            terms = ", ".join(m.group(0) for m in matches if m)
            evidence.append(
                ev(
                    EvidenceForm.STRING,
                    f"family={family} terms={terms}",
                    kind=EvidenceKind.STATIC_STRING,
                )
            )
    return finish(evidence)
