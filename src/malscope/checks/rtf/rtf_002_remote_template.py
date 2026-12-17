r"""RTF-002: Remote template reference (catalog 8.8).

What/why: ``{\\*\\template ...}`` whose (escape-decoded) value starts with
``http(s)://``, ``\\\\`` or ``file://``: remote template loading without macros
(T1221).

Severity: high.

FP: low.
"""

from __future__ import annotations

from malscope.checks.rtf import _patterns as pt
from malscope.checks.scr import _common as cm
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import ScoreCategory, Severity
from malscope.core.modelkeys import RTF


@check(
    id="RTF-002",
    slug="RTF.TEMPLATE.REMOTE",
    title="Remote template reference in RTF",
    description="The RTF \\template points to a remote URL/UNC/file location (T1221). CL 4.7.",
    recommendation="Collect the template location as IOC and block it.",
    applies_to=("rtf",),
    default_severity=Severity.HIGH,
    score_category=ScoreCategory.CAPABILITY,
    rule_ref="11.3/capability/autoexec_doc",
    dedup_key="remote_content",
    suppresses=("STR-010",),
    attack=("T1221",),
    models=(RTF,),
    checklist_ref="4.7",
)
def rtf_remote_template(ctx: CheckContext) -> CheckOutcome:
    """Remote template value."""
    tpl = (ctx.model(RTF).template or "").strip()
    if not tpl.lower().startswith(pt.REMOTE_PREFIXES):
        return CheckOutcome.passed()
    return cm.outcome([cm.field_evidence("\\template", tpl)], default=Severity.HIGH)
