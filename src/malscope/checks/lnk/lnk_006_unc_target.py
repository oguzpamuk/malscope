r"""LNK-006: UNC / WebDAV target or working directory (catalog 8.11).

What/why: target path, ``WORKING_DIR`` or LinkInfo ``NetName`` is
``\\\\host\\...`` / ``\\\\host@SSL\\DavWWWRoot\\...`` with an external host (FQDN
or IP; a bare NetBIOS name is internal, STR-010 rule; ``ioc_allowlist`` domains
are internal). Running directly from a remote share also leaks NTLM.

Severity: high.

FP: low-medium - internal FQDN shares (use the allowlist).
"""

from __future__ import annotations

from malscope.checks.lnk import _common as lk
from malscope.checks.scr import _common as cm
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import ScoreCategory, Severity
from malscope.core.modelkeys import LNK


@check(
    id="LNK-006",
    slug="LNK.TARGET.UNC_WEBDAV",
    title="Shortcut target or working directory on a remote share",
    description=(
        "The shortcut target, working directory or network name points to an external "
        "UNC/WebDAV share, enabling remote execution and NTLM leakage. CL 4.10."
    ),
    recommendation="Block the remote host; check for NTLM authentication attempts to it.",
    applies_to=("lnk",),
    default_severity=Severity.HIGH,
    score_category=ScoreCategory.CAPABILITY,
    dedup_key="remote_content",
    suppresses=("STR-010",),
    attack=("T1105", "T1187"),
    models=(LNK,),
    checklist_ref="4.10",
)
def lnk_unc_target(ctx: CheckContext) -> CheckOutcome:
    """Report fields pointing at an external UNC host."""
    lnk = ctx.model(LNK)
    evidence = []
    for field, value in (
        *lk.targets(lnk),
        ("LNK.WORKING_DIR", lnk.working_dir),
        ("LNK.NET_NAME", lnk.net_name),
    ):
        host = cm.unc_host(value)
        if value and host and cm.host_is_external(host, ctx.settings.ioc_allowlist):
            evidence.append(lk.lnk_field(field, value))
    return cm.outcome(evidence, default=Severity.HIGH)
