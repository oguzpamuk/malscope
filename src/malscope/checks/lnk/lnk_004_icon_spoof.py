r"""LNK-004: Remote or imitated icon (catalog 8.11).

What/why: ``ICON_LOCATION`` (or IconEnvironmentDataBlock): (a) starts with
``\\\\``, ``http`` or ``file://`` - remote icon, also an NTLM leak; (b) the
target is a LOLBin while the icon shows a document/folder application
(``shell32.dll`` index in {1,3,4,70,71,134,175,267}, ``imageres.dll``,
``msedge.exe``, ``AcroRd32.exe``, ``WINWORD.EXE``, ``EXCEL.EXE`` or a
``.pdf``/``.docx`` file).

Severity: medium for (b); high for (a).

FP: medium for (b).
"""

from __future__ import annotations

from malscope.checks.lnk import _common as lk
from malscope.checks.lnk import _patterns as pt
from malscope.checks.scr import _common as cm
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import ScoreCategory, Severity
from malscope.core.modelkeys import LNK
from malscope.core.models import Evidence


def _imitates_document(icon: str, index: int) -> bool:
    name = cm.basename(icon).lower()
    if name == "shell32.dll":
        return index in pt.DOC_ICON_SHELL32_INDEXES
    return name in pt.DOC_ICON_FILES or (cm.ext_of(name) or "") in pt.DOC_ICON_EXT


@check(
    id="LNK-004",
    slug="LNK.ICON.SPOOF",
    title="Shortcut uses a remote or document-imitating icon",
    description=(
        "The shortcut icon is loaded from a remote location (UNC/WebDAV/URL, NTLM leak) or "
        "imitates a document application while the target is a LOLBin. CL 4.10."
    ),
    recommendation="Treat remote icons as NTLM leak attempts; compare icon and real target.",
    applies_to=("lnk",),
    default_severity=Severity.MEDIUM,
    score_category=ScoreCategory.DELIVERY,
    rule_ref="11.3/delivery/double_ext_rtlo_icon",
    suppresses=("STR-010",),
    attack=("T1036.008", "T1187", "T1027.012"),
    models=(LNK,),
    checklist_ref="4.10",
)
def lnk_icon_spoof(ctx: CheckContext) -> CheckOutcome:
    """Remote icon -> high; document icon on a LOLBin target -> medium."""
    lnk = ctx.model(LNK)
    evidence: list[Evidence] = []
    remote = False
    for field, icon in (
        ("LNK.ICON_LOCATION", lnk.icon_location),
        ("LNK.ICON_ENV", lnk.icon_env_location),
    ):
        if not icon:
            continue
        value = lk.expand_env(icon.strip().strip('"'))
        if value.startswith("\\\\") or value.lower().startswith(("http:", "https:", "file://")):
            remote = True
            evidence.append(lk.lnk_field(field, value, raises=True))
        else:
            lol = lk.lolbin_target(lnk)
            if lol and _imitates_document(value, lnk.icon_index):
                evidence.append(lk.lnk_field(field, f"{value},{lnk.icon_index}"))
                evidence.append(lk.lnk_field(lol[0], lol[1]))
    return cm.outcome(
        evidence,
        default=Severity.MEDIUM,
        severity=Severity.HIGH if remote else None,
        reason="icon is loaded from a remote location (UNC/WebDAV/URL)" if remote else None,
    )
