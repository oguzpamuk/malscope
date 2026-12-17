"""CMB-001: Macro document - auto-exec + command/download (catalog 8.20).

What/why: in the document's subtree (the document and its VBA children):
OFF-002 (auto-exec) AND (OFF-003 command execution OR OFF-005 at critical)
AND (OFF-004 download OR an STR-001 URL). "AutoOpen + Shell + URL" is the
full PRD UC-04 pattern.

Severity: critical - several independent strong signals on one document.

FP: low.
"""

from __future__ import annotations

from malscope.core.check import CheckOutcome, check
from malscope.core.context import CorrelationContext
from malscope.core.enums import CheckScope, ScoreCategory, Severity
from malscope.correlation import _common as kx


def _has_url(ev_values: list[str]) -> bool:
    return any("://" in v or v.lower().startswith(("hxxp", "www.")) for v in ev_values)


@check(
    id="CMB-001",
    slug="CMB.OFFICE.MACRO_AUTOEXEC_DOWNLOAD",
    title="Macro document: auto-exec plus command/download",
    description=(
        "The document's VBA runs automatically and can execute commands (or is a shellcode "
        "runner) and download content (or references a URL). CL 4.6, 11.1."
    ),
    recommendation="Treat as malicious downloader document; collect URLs and escalate.",
    applies_to=("office",),
    default_severity=Severity.CRITICAL,
    score_category=ScoreCategory.CAPABILITY,
    rule_ref="11.3/capability/autoexec_doc",
    dedup_key="autoexec",
    attack=("T1204.002", "T1059.005", "T1105"),
    scope=CheckScope.CORRELATION,
    checklist_ref="4.6, 11.1",
)
def cmb_macro_autoexec_download(ctx: CorrelationContext) -> CheckOutcome:
    """OFF-002 and (OFF-003 or critical OFF-005) and (OFF-004 or STR-001 URL).

    Evaluated on the outermost office document only: a nested office artifact
    (``vbaProject.bin`` inside a ``.docm``) is part of the same chain.
    """
    if kx.has_ancestor_of_group(ctx, "office"):
        return CheckOutcome.passed()
    scope = ctx.subtree()
    auto = kx.any_of(ctx, ["OFF-002"], scope)
    run = kx.any_of(ctx, ["OFF-003"], scope) + kx.any_of(ctx, ["OFF-005"], scope, Severity.CRITICAL)
    dl = kx.any_of(ctx, ["OFF-004"], scope)
    dl += [f for f in kx.any_of(ctx, ["STR-001"], scope) if _has_url([e.value for e in f.evidence])]
    if auto and run and dl:
        return kx.hit(ctx, [auto[0], run[0], dl[0]])
    return CheckOutcome.passed()
