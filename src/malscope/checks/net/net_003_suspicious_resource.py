"""NET-003: Suspicious embedded resource (catalog 8.4).

What: ``ManifestResource`` entries (name, offset, size) are inspected with fixed
offset reads: size >= 32 KB and entropy >= 7.2; image resources
(``.png``/``.bmp``) >= 256 KB (pixel steganography candidate); or content
starting with an executable/archive magic (``MZ``, ``PK``, gzip). Parsing of
``.resources`` (``ResourceReader``) containers is an analyzer task and not done
here (open item). Executable content is carved by the extractor.

Why: payload store of .NET loaders (CL 4.2).

Severity: medium; high when a resource starts with ``MZ``/``PK``/gzip, unless
it is a Costura.Fody resource (``costura.*.compressed``; noted in the
description, no escalation).

FP: medium (images, embedded libraries).
"""

from __future__ import annotations

from malscope.checks.gen._base import entropy_sampled, ev, finish, hex_head
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import EvidenceForm, LocationKind, ScoreCategory, Severity
from malscope.core.modelkeys import DOTNET

_MAGICS = ((b"MZ", "MZ"), (b"PK\x03\x04", "PK"), (b"\x1f\x8b", "gzip"))


def is_costura(name: str) -> bool:
    """Costura.Fody embedded assembly resource."""
    n = name.lower()
    return n.startswith("costura.") and n.endswith(".compressed")


@check(
    id="NET-003",
    title="Suspicious embedded .NET resource",
    description=(
        "A manifest resource is large and high-entropy, an oversized image, or starts "
        "with an executable/archive magic - the payload store of .NET loaders (CL 4.2)."
    ),
    recommendation="Extract the resource and analyse it as a separate artifact.",
    applies_to=("dotnet",),
    default_severity=Severity.MEDIUM,
    score_category=ScoreCategory.STRUCTURE,
    rule_ref="11.3/structure/high_entropy_stub",
    dedup_key="embedded_pe",
    attack=("T1027.009",),
    models=(DOTNET,),
    checklist_ref="4.2",
    params={"min_size": 32 * 1024, "min_entropy": 7.2, "image_size": 256 * 1024},
)
def net_suspicious_resource(ctx: CheckContext) -> CheckOutcome:
    """Grade each manifest resource."""
    model = ctx.model(DOTNET)
    evidence = []
    escalate = False
    costura = False
    for name, off, size in model.resources:
        ctx.budget.check()
        head = ctx.data.read(off, 16)
        magic = next((label for m, label in _MAGICS if head.startswith(m)), None)
        is_img = name.lower().endswith((".png", ".bmp"))
        reason = None
        raises = False
        if magic:
            reason = f"starts with {magic}"
            raises = not is_costura(name)
            costura |= is_costura(name)
        elif is_img and size >= ctx.param("image_size", 256 * 1024):
            reason = "oversized image resource"
        elif size >= ctx.param("min_size", 32 * 1024):
            ent, _ = entropy_sampled(ctx.data, off, size, max_bytes=1 << 20, budget=ctx.budget)
            if ent >= ctx.param("min_entropy", 7.2):
                reason = f"entropy={ent:.2f}"
        if reason:
            escalate |= raises
            evidence.append(
                ev(
                    EvidenceForm.BYTES,
                    f"resource {name} size={size} {reason}",
                    offset=off,
                    loc=LocationKind.PE_RESOURCE,
                    resource_id=name,
                    hex_preview=hex_head(head),
                    raises=raises,
                )
            )
    return finish(
        evidence,
        severity=Severity.HIGH if escalate else None,
        reason="resource contains executable/archive content" if escalate else None,
        detail=(
            "Costura.Fody embedded assemblies detected; not escalated."
            if costura and evidence
            else None
        ),
    )
