"""OFF-004: Download / network / file write from a macro (catalog 8.7).

What/why: ``URLDownloadToFile``, ``MSXML2.XMLHTTP``, ``WinHttp``,
``Microsoft.XMLHTTP``, ``InternetExplorer.Application``, ``ADODB.Stream`` +
``SaveToFile``, ``.responseBody``, ``Open ... For Binary/Output As``,
``Put #`` - downloader macro profile.

Severity: medium; high when OFF-003 command-execution tokens appear in the same
artifact (a same-artifact property, so no CMB is needed; CMB-001 may raise
the document to critical).

FP: medium.
"""

from __future__ import annotations

from malscope.checks.off import _common as oc
from malscope.checks.off import _patterns as pt
from malscope.checks.scr import _common as cm
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import ScoreCategory, Severity


@check(
    id="OFF-004",
    slug="OFF.VBA.DOWNLOAD",
    title="Macro downloads or writes files",
    description=(
        "The VBA code can download content or write files (URLDownloadToFile, XMLHTTP, "
        "WinHttp, ADODB.Stream SaveToFile, binary file output). Escalated when the same "
        "artifact also executes commands. CL 4.6 B."
    ),
    recommendation="Extract URLs and written paths; check whether the written file is executed.",
    applies_to=("office", "vba_source"),
    default_severity=Severity.MEDIUM,
    score_category=ScoreCategory.CAPABILITY,
    rule_ref="11.3/capability/download_cradle",
    dedup_key="download_exec",
    attack=("T1105",),
    checklist_ref="4.6 B",
)
def off_macro_download(ctx: CheckContext) -> CheckOutcome:
    """Download tokens; command execution in the same artifact escalates."""
    hits = oc.vba_find(ctx, pt.DOWNLOAD)
    if not hits:
        return CheckOutcome.passed(patterns_evaluated=len(pt.DOWNLOAD))
    exec_hits = oc.vba_find(ctx, pt.CMD_EXEC)
    esc = bool(exec_hits)
    evidence = [oc.vba_evidence(s, m) for s, m in hits]
    if esc:
        s, m = exec_hits[0]
        evidence.append(oc.vba_evidence(s, m, raises=True))
    return cm.outcome(
        evidence,
        default=Severity.MEDIUM,
        severity=Severity.HIGH if esc else None,
        reason="the same VBA code also executes commands (OFF-003 evidence)" if esc else None,
        patterns_evaluated=len(pt.DOWNLOAD) + len(pt.CMD_EXEC),
    )
