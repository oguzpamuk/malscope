"""NET-002: Reflective assembly loading (catalog 8.4).

What: ``MemberRef`` names (normalised ``ns.type.member``):
``System.Reflection.Assembly::Load`` (any ``Load*`` overload incl.
``LoadFile``/``LoadFrom``), ``AppDomain::Load``, ``MethodBase::Invoke`` +
``get_EntryPoint``, ``Activator::CreateInstance`` + ``Assembly::GetType``,
``System.Reflection.Emit.*``. Hit requires ``Assembly.Load`` (or
``AppDomain.Load``) or ``Emit`` together with ``Invoke``/``EntryPoint``. The
``byte[]`` signature blob check of the catalog needs signature decoding and is
an open model item (``DotnetModel`` has no signatures).

Why: fileless multi-stage loading (AgentTesla/Formbook loader pattern) (CL 4.2).

Severity: medium; high when a ``ManifestResource`` >= 32 KB with entropy >= 7.2
is also present.

FP: medium (plugin-based legitimate applications).
"""

from __future__ import annotations

from malscope.checks.gen._base import entropy_sampled, ev, finish
from malscope.checks.net._common import member_key
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import EvidenceForm, EvidenceKind, ScoreCategory, Severity
from malscope.core.modelkeys import DOTNET


@check(
    id="NET-002",
    title="Reflective assembly loading",
    description=(
        "Member references load assemblies from memory or emit and invoke code at run "
        "time, typical for fileless multi-stage loaders (CL 4.2)."
    ),
    recommendation="Extract the loaded payload (resources/decoded children) and analyse it.",
    applies_to=("dotnet",),
    default_severity=Severity.MEDIUM,
    score_category=ScoreCategory.CAPABILITY,
    rule_ref="11.3/capability/injection_shellcode",
    dedup_key="injection",
    attack=("T1620",),
    models=(DOTNET,),
    checklist_ref="4.2",
    params={"min_resource_size": 32 * 1024, "min_entropy": 7.2},
)
def net_reflective_load(ctx: CheckContext) -> CheckOutcome:
    """Hit on Assembly.Load or Emit + Invoke/EntryPoint."""
    model = ctx.model(DOTNET)
    refs = {member_key(r): r for r in (*model.member_refs, *model.type_refs)}
    load = [r for k, r in refs.items() if ".assembly.load" in k or "appdomain.load" in k]
    emit = [r for k, r in refs.items() if "reflection.emit." in k]
    invoke = [
        r for k, r in refs.items() if k.endswith(("methodbase.invoke", ".invoke", "get_entrypoint"))
    ]
    activator = [
        r for k, r in refs.items() if "activator.createinstance" in k or "assembly.gettype" in k
    ]
    if not load and not (emit and invoke):
        return CheckOutcome.passed()
    evidence = [
        ev(EvidenceForm.FIELD, f"MemberRef {r}", kind=EvidenceKind.INFERRED)
        for r in sorted({*load, *emit[:3], *invoke[:3], *activator[:3]})
    ]
    big = []
    for name, off, size in model.resources:
        if size >= ctx.param("min_resource_size", 32 * 1024):
            ent, _ = entropy_sampled(ctx.data, off, size, max_bytes=1 << 20, budget=ctx.budget)
            if ent >= ctx.param("min_entropy", 7.2):
                big.append(
                    ev(
                        EvidenceForm.METRIC,
                        f"resource {name} size={size} entropy={ent:.2f}",
                        offset=off,
                        raises=True,
                    )
                )
    return finish(
        evidence + big,
        severity=Severity.HIGH if big else None,
        reason="large high-entropy manifest resource present" if big else None,
    )
