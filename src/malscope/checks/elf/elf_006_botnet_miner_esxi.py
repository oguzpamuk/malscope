"""ELF-006: Botnet / miner / ESXi-targeting strings (catalog 8.5).

What: classes - (a) Mirai/Gafgyt: ``/bin/busybox`` plus one of ``MIRAI``,
``ECCHI``, ``dvrHelper``, ``/proc/net/tcp`` or a telnet credential pair;
(b) DDoS command names (``udpplainflood``, ``synflood`` ..., ``attack_udp``
...); (c) ESXi: ``esxcli vm process kill``, ``vim-cmd vmsvc/power.off``,
``.vmdk/.vmx/.vmsn``; (d) STR-006 miner indicators. At least two indicators of
one class are required (busybox alone never triggers class a).

Why: the main Linux/IoT threat classes (CL 4.3).

Severity: high. Scoring: ``dedup_key=botnet``; the catalog's per-hit rule
(``ransomware_logic`` for ESXi) cannot be expressed statically and is noted in
the evidence (class label).

FP: low.

Suppresses: STR-006 (same miner evidence).
"""

from __future__ import annotations

from malscope.checks.elf._patterns import BUSYBOX, DDOS, ESXI, MIRAI
from malscope.checks.gen._base import finish
from malscope.checks.gen._text import Hit, hit_evidence, search_all, text_index
from malscope.checks.str._patterns import MINER
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import ScoreCategory, Severity
from malscope.core.modelkeys import TEXT


def _distinct(hits: list[Hit]) -> int:
    return len({h.value.lower() for h in hits})


@check(
    id="ELF-006",
    title="Botnet, miner or ESXi-targeting strings",
    description=(
        "Indicators of Mirai/Gafgyt-style botnets, DDoS modules, ESXi VM-killing ransomware "
        "or crypto miners were found (CL 4.3)."
    ),
    recommendation="Identify the family; for ESXi indicators treat as ransomware.",
    applies_to=("elf",),
    default_severity=Severity.HIGH,
    score_category=ScoreCategory.CAPABILITY,
    dedup_key="botnet",
    suppresses=("STR-006",),
    attack=("T1498", "T1110", "T1486", "T1496"),
    models=(TEXT,),
    checklist_ref="4.3",
)
def elf_botnet_miner_esxi(ctx: CheckContext) -> CheckOutcome:
    """Hit when any class has >= 2 indicators."""
    idx = text_index(ctx.model(TEXT))
    busybox = list(search_all(idx, (BUSYBOX,), ctx))
    mirai = list(search_all(idx, MIRAI, ctx)) if busybox else []
    classes = {
        "botnet": busybox + mirai if mirai else [],
        "ddos": list(search_all(idx, (DDOS,), ctx)),
        "esxi": list(search_all(idx, ESXI, ctx)),
        "miner": list(search_all(idx, MINER, ctx)),
    }
    evidence = []
    for hits in classes.values():
        if _distinct(hits) >= 2:
            evidence += [hit_evidence(idx, h, ctx) for h in hits]
    return finish(evidence)
