"""NET-007: NativeAOT / single-file bundle (analysis boundary) (catalog 8.4).

What: single-file bundle - the 32-byte .NET bundle signature
(``8b 12 02 b9 6a 61 20 38 ...``) in the overlay (or anywhere when no overlay
is known); NativeAOT - ``DotnetModel.is_native_aot`` or, without a CLR header,
the strings ``__managed__Main``, ``S_P_CoreLib_``, ``RhpNewFast``.

Why: IL is either absent or must be extracted first; static visibility is
limited (CL 4.2, 5).

Severity: info.

FP: not applicable.
"""

from __future__ import annotations

from malscope.checks.gen._base import ev, finish, multi_find
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import EvidenceForm, ScoreCategory, Severity
from malscope.core.modelkeys import DOTNET, PE

BUNDLE_SIGNATURE = bytes.fromhex("8b1202b96a612038727b930214d7a03213f5b9e6efae3318ee3b2dce24b36aae")
AOT_MARKERS = (b"__managed__Main", b"S_P_CoreLib_", b"RhpNewFast")


@check(
    id="NET-007",
    title=".NET NativeAOT or single-file bundle (analysis boundary)",
    description=(
        "The program is a .NET single-file bundle or a NativeAOT binary, so IL metadata "
        "checks see little or nothing (CL 4.2, 5)."
    ),
    recommendation="Extract the bundle (e.g. sfextract) or analyse NativeAOT code natively.",
    applies_to=("dotnet", "pe_exe"),
    default_severity=Severity.INFO,
    score_category=ScoreCategory.META,
    models=(PE,),
    checklist_ref="4.2, 5",
)
def net_nativeaot_bundle(ctx: CheckContext) -> CheckOutcome:
    """Report bundle signatures and NativeAOT markers."""
    pe = ctx.model(PE)
    start = pe.overlay_offset or 0
    bundle = multi_find(ctx.data, (BUNDLE_SIGNATURE,), budget=ctx.budget, start=start, max_hits=1)
    evidence = [
        ev(EvidenceForm.BYTES, "format=single-file bundle (bundle signature)", offset=o)
        for o in bundle.get(BUNDLE_SIGNATURE, ())
    ]
    dotnet = ctx.try_model(DOTNET)
    if dotnet is not None and dotnet.is_native_aot:
        evidence.append(ev(EvidenceForm.FIELD, "format=NativeAOT (analyzer)"))
    elif not pe.is_dotnet:
        found = multi_find(ctx.data, AOT_MARKERS, budget=ctx.budget, max_hits=1)
        evidence += [
            ev(EvidenceForm.STRING, f"format=NativeAOT marker={m.decode()}", offset=found[m][0])
            for m in AOT_MARKERS
            if m in found
        ]
    return finish(evidence)
