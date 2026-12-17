"""NET-001: Obfuscator trace (catalog 8.4).

What: TypeDef/TypeRef/CustomAttribute names of known obfuscators
(``ConfusedByAttribute``, ``DotfuscatorAttribute``,
``SmartAssembly.Attributes.PoweredByAttribute``, ``BabelAttribute``,
``Xenocode``, ``ObfuscatedByGoliath``), Eazfuscator ``#=q`` names, .NET Reactor
``<PrivateImplementationDetails>{GUID}`` with many single-letter methods, and
the name heuristic: >= 30 % of TypeDef/MethodDef names (at least 10 names) are
non-printable or contain control/invisible or non-Latin look-alike characters
(ConfuserEx style). Requires ``DotnetModel.type_defs/method_defs/custom_attributes``.

Why: obfuscation is also used commercially but is very common in .NET RATs (CL 4.2).

Severity: medium.

FP: medium.
"""

from __future__ import annotations

from malscope.checks.gen._base import ev, finish
from malscope.checks.net._common import (
    OBFUSCATOR_MARKERS,
    any_name,
    eazfuscator,
    names_of,
    reactor,
    suspicious_name,
)
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import EvidenceForm, ScoreCategory, Severity
from malscope.core.modelkeys import DOTNET


@check(
    id="NET-001",
    title=".NET obfuscator trace",
    description="Metadata names reveal a known .NET obfuscator or obfuscated identifiers (CL 4.2).",
    recommendation="Deobfuscate (e.g. de4dot) in isolation before deeper analysis.",
    applies_to=("dotnet",),
    default_severity=Severity.MEDIUM,
    score_category=ScoreCategory.STRUCTURE,
    rule_ref="11.3/structure/packer",
    dedup_key="packer",
    attack=("T1027.002",),
    models=(DOTNET,),
    checklist_ref="4.2",
    params={"min_ratio": 0.3, "min_names": 10},
)
def net_obfuscator(ctx: CheckContext) -> CheckOutcome:
    """Hit on obfuscator markers or a high ratio of obfuscated names."""
    model = ctx.model(DOTNET)
    names = names_of(model)
    evidence = []
    for tool, marker in OBFUSCATOR_MARKERS:
        name = any_name(names, marker)
        if name:
            evidence.append(ev(EvidenceForm.FIELD, f"obfuscator={tool} marker={name}"))
    eaz = eazfuscator(names)
    if eaz:
        evidence.append(ev(EvidenceForm.FIELD, f"obfuscator=Eazfuscator marker={eaz}"))
    pid = reactor(names)
    single = sum(1 for m in model.method_defs if len(m) == 1)
    if pid and single >= 10:
        evidence.append(
            ev(
                EvidenceForm.FIELD,
                f"obfuscator=.NET Reactor marker={pid} single_letter_methods={single}",
            )
        )
    ids = [*model.type_defs, *model.method_defs]
    bad = sum(1 for n in ids if suspicious_name(n))
    if len(ids) >= ctx.param("min_names", 10) and bad / len(ids) >= ctx.param("min_ratio", 0.3):
        evidence.append(ev(EvidenceForm.METRIC, f"obfuscated_names={bad}/{len(ids)}"))
    return finish(evidence)
