r"""STR-025: Attack framework default artefacts (catalog 8.2).

What: Cobalt Strike default named pipes (``\\.\pipe\MSSE-<n>-server``,
``msagent_xx``, ``status_xx``, ``postex_xxxx``, ``postex_ssh_xxxx``) and the
``%c%c%c%c%c%c%c%c%cMSSE-%d-server`` format string; ``ReflectiveLoader``
together with ``beacon``; Sliver (``sliverpb``, ``github.com/bishopfox/sliver``);
Metasploit (``meterpreter``, ``metsrv.dll``, ``ext_server_``); Havoc
(``demon.x64``); Mythic (``mythic``, ``apfell``); Donut (``donut`` together
with ``instance``).

Why: default artefacts of known offensive frameworks do not occur in
legitimate software (outside red-team context) (CL 4.27, 6.7).

Severity: high.

FP: low (authorised red-team operations).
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
    id="STR-025",
    title="Default artefacts of an offensive framework (C2)",
    description=(
        "Default named pipes, module names or loader strings of Cobalt Strike, Sliver, "
        "Metasploit, Havoc, Mythic or Donut were found (CL 4.27, 6.7)."
    ),
    recommendation="Hunt for the framework's network and host artefacts; escalate to IR.",
    applies_to=("*",),
    default_severity=Severity.HIGH,
    score_category=ScoreCategory.CAPABILITY,
    rule_ref="11.3/capability/injection_shellcode",
    dedup_key="c2_framework",
    attack=("T1071.001", "T1055"),
    models=(TEXT,),
    checklist_ref="4.27, 6.7",
)
def str_c2_framework(ctx: CheckContext) -> CheckOutcome:
    """Hit on single framework markers or complete marker pairs."""
    idx = text_index(ctx.model(TEXT))
    hits = list(search_all(idx, sp.C2_SINGLE, ctx))
    for _name, first, second in sp.C2_PAIRS:
        a = list(search_all(idx, (first,), ctx))
        b = list(search_all(idx, (second,), ctx)) if a else []
        if a and b:
            hits.extend(a + b)
    return finish(hit_evidence(idx, h, ctx) for h in hits)
