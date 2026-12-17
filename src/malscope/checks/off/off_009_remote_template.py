r"""OFF-009: Remote template injection (catalog 8.7).

What/why: an external relationship (``TargetMode="External"``) of type
``.../attachedTemplate`` whose ``Target`` starts with ``http(s)://``, ``\\\\``
or ``file://`` (usually ``word/_rels/settings.xml.rels``). Pulls a macro
template remotely while the document itself has no macro (T1221).

Severity: high.

FP: low - corporate template servers (allowlist internal FQDNs via
``ioc_allowlist``).
"""

from __future__ import annotations

from malscope.checks.off import _common as oc
from malscope.checks.scr import _common as cm
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import ScoreCategory, Severity
from malscope.core.modelkeys import OOXML

_REMOTE = ("http://", "https://", "\\\\", "file://")


def _allowlisted(target: str, allow: tuple[str, ...]) -> bool:
    t = target.strip()
    host = cm.unc_host(t)
    if host is None and t.lower().startswith(("http://", "https://")):
        host = t.split("//", 1)[1].split("/", 1)[0].split(":", 1)[0]
    return host is not None and not cm.host_is_external(host, allow) and "." in host


@check(
    id="OFF-009",
    slug="OFF.OOXML.REMOTE_TEMPLATE",
    title="Remote template injection",
    description=(
        "An external attachedTemplate relationship loads a template from a remote location, "
        "fetching macros without embedding them (T1221). CL 4.6 D."
    ),
    recommendation="Collect the template URL as IOC; block it; check proxy logs for retrieval.",
    applies_to=("ooxml",),
    default_severity=Severity.HIGH,
    score_category=ScoreCategory.CAPABILITY,
    rule_ref="11.3/capability/autoexec_doc",
    dedup_key="remote_content",
    suppresses=("OFF-011", "STR-010"),
    attack=("T1221",),
    models=(OOXML,),
    checklist_ref="4.6 D",
)
def off_remote_template(ctx: CheckContext) -> CheckOutcome:
    """External attachedTemplate relationships with remote targets."""
    model = ctx.model(OOXML)
    evidence = [
        oc.rel_evidence(r)
        for r in model.relationships
        if r.external
        and oc.rel_short_type(r) == "attachedtemplate"
        and r.target.strip().lower().startswith(_REMOTE)
        and not _allowlisted(r.target, ctx.settings.ioc_allowlist)
    ]
    return cm.outcome(evidence, default=Severity.HIGH)
