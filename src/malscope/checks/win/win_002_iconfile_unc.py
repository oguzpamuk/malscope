r"""WIN-002: IconFile / IconLocation on a UNC path - NTLM leak (catalog 8.15).

What/why: ``.url`` ``IconFile=\\\\host\\...`` or ``.scf`` ``[Shell]``
``IconFile=\\\\host\\...`` / ``IconFile=http...`` with an external host (STR-010
rule). Merely displaying the folder triggers authentication; there is no
legitimate use. LNK icons are handled by LNK-004.

Severity: high.

FP: very low.
"""

from __future__ import annotations

from malscope.checks.scr import _common as cm
from malscope.checks.win import _common as wc
from malscope.checks.win import _patterns as pt
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import LocationKind, ScoreCategory, Severity
from malscope.core.filetypes import FileType
from malscope.core.modelkeys import TEXT
from malscope.core.models import Location


@check(
    id="WIN-002",
    slug="WIN.ICON.UNC_NTLM_LEAK",
    title="IconFile on a remote UNC/HTTP location (NTLM leak)",
    description=(
        "The .url/.scf icon is loaded from an external UNC or HTTP location; browsing the "
        "folder leaks NTLM credentials. CL 4.17."
    ),
    recommendation="Block SMB/WebDAV to the host; look for authentication attempts to it.",
    applies_to=("url", "scf"),
    default_severity=Severity.HIGH,
    score_category=ScoreCategory.CAPABILITY,
    dedup_key="ntlm_leak",
    suppresses=("STR-010",),
    attack=("T1187",),
    models=(TEXT,),
    checklist_ref="4.17",
)
def win_iconfile_unc(ctx: CheckContext) -> CheckOutcome:
    """External UNC/HTTP IconFile values."""
    text = cm.bounded(ctx.model(TEXT).text)
    section = "Shell" if ctx.real_type is FileType.SCF else "InternetShortcut"
    evidence = []
    for off, icon in wc.section_values(text, section, pt.ICONFILE_KEY):
        host = cm.unc_host(icon)
        remote_unc = host is not None and cm.host_is_external(host, ctx.settings.ioc_allowlist)
        http = icon.lower().startswith(("http://", "https://"))
        if remote_unc or http:
            evidence.append(
                cm.field_evidence(
                    "IconFile", icon, location=Location(kind=LocationKind.OFFSET, offset=off)
                )
            )
    return cm.outcome(evidence, default=Severity.HIGH)
