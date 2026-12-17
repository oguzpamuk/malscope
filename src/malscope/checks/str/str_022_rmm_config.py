"""STR-022: Remote management (RMM) tool configuration trace (catalog 8.2).

What: ``ScreenConnect.Client``, ``.screenconnect.com``, ``relay.screenconnect``,
ScreenConnect ``h=...&p=...&k=`` parameters, ``client32.ini`` together with
``GatewayAddress=`` (NetSupport), ``NetSupport``, ``AnyDesk`` together with
``ad.anynet``, ``atera``, ``SimpleHelp``, ``remoteutilities``, ``MeshAgent``,
``tacticalrmm``.

Why: RMM tools are legitimate; shipped with an actor configuration they are
malicious (CL 11.2), but ownership of the configuration cannot be decided
statically - low, passed to AI as context.

Severity: low.

FP: high (internal RMM use).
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
    id="STR-022",
    title="Remote management (RMM) tool configuration trace",
    description=(
        "Configuration strings of a remote monitoring and management tool are present; "
        "attackers frequently deploy such tools with their own relay (CL 4.13)."
    ),
    recommendation="Verify whether the RMM relay/host belongs to your organisation.",
    applies_to=("*",),
    default_severity=Severity.LOW,
    score_category=ScoreCategory.CAPABILITY,
    attack=("T1219",),
    models=(TEXT,),
    checklist_ref="4.13",
)
def str_rmm_config(ctx: CheckContext) -> CheckOutcome:
    """Hit on single RMM markers and on complete marker pairs."""
    idx = text_index(ctx.model(TEXT))
    hits = list(search_all(idx, sp.RMM, ctx))
    for first, second in sp.RMM_PAIRS:
        a = list(search_all(idx, (first,), ctx))
        b = list(search_all(idx, (second,), ctx)) if a else []
        if a and b:
            hits.extend(a + b)
    return finish(hit_evidence(idx, h, ctx) for h in hits)
