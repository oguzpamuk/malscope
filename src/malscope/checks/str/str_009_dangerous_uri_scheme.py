"""STR-009: Dangerous URI scheme / protocol handler (catalog 8.2).

What: ``ms-msdt:``, ``search-ms:``, ``search:query=``, ``ms-officecmd:``,
``ms-appinstaller:``, ``!x-usc:``, ``mhtml:``, ``ms-excel:ofe|``,
``ms-word:ofe|``, ``ms-cxh(-full):``, ``ms-settings:``, ``jar:file:``.

Why: used by Follina (CVE-2022-30190), CVE-2021-40444 and WebDAV search
delivery chains; their presence in a document or script is a strong
indicator (CL 4.6 D).

Severity: high.

FP: low (OS components and Office binaries themselves; a signed-Microsoft
allowlist is a later option).
"""

from __future__ import annotations

from malscope.checks.gen._base import finish
from malscope.checks.str import _patterns as sp
from malscope.checks.str._common import pattern_evidence
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import ScoreCategory, Severity
from malscope.core.modelkeys import TEXT


@check(
    id="STR-009",
    title="Dangerous URI scheme or protocol handler",
    description=(
        "A protocol handler abused by known exploitation and delivery chains (Follina, "
        "CVE-2021-40444, search-ms WebDAV lures) is referenced (CL 4.6)."
    ),
    recommendation="Inspect the surrounding content for the full handler invocation.",
    applies_to=("*",),
    default_severity=Severity.HIGH,
    score_category=ScoreCategory.CAPABILITY,
    rule_ref="11.3/capability/autoexec_doc",
    attack=("T1203", "T1218"),
    models=(TEXT,),
    checklist_ref="4.6 D",
)
def str_dangerous_uri_scheme(ctx: CheckContext) -> CheckOutcome:
    """Hit on any dangerous scheme."""
    _, evidence, _ = pattern_evidence(ctx, (sp.URI_SCHEME,))
    return finish(evidence)
