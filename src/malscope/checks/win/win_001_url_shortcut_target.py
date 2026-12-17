r"""WIN-001: .url file points to a remote or local executable target (catalog 8.15).

What/why: ``[InternetShortcut]`` ``URL=`` with scheme ``file:``, ``\\\\``,
``search-ms:``, ``ms-*:`` or an executable extension; ``WorkingDirectory=`` on
a UNC path; ``ShowCommand=7``. Plain ``http(s)`` bookmarks are passed (STR-001
reports them). WebDAV payload retrieval and NTLM leakage.

Severity: medium; high when ``URL=file://`` / UNC / WebDAV or the target
extension is in ``EXEC_EXT``.

FP: low.
"""

from __future__ import annotations

from malscope.checks.scr import _common as cm
from malscope.checks.win import _common as wc
from malscope.checks.win import _patterns as pt
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import LocationKind, ScoreCategory, Severity
from malscope.core.modelkeys import TEXT
from malscope.core.models import Evidence, Location


def _loc(offset: int) -> Location:
    return Location(kind=LocationKind.OFFSET, offset=offset)


@check(
    id="WIN-001",
    slug="WIN.URL.EXECUTABLE_TARGET",
    title=".url shortcut pointing to a remote/executable target",
    description=(
        "The Internet shortcut targets a file:/UNC/WebDAV location, a search-ms/ms-* handler "
        "or an executable, or uses a UNC working directory. Escalated for file/UNC targets "
        "and executable extensions. CL 4.17."
    ),
    recommendation="Block the remote host; check for WebDAV/NTLM traffic to it.",
    applies_to=("url",),
    default_severity=Severity.MEDIUM,
    score_category=ScoreCategory.DELIVERY,
    dedup_key="remote_content",
    suppresses=("STR-010", "STR-009"),
    attack=("T1204.002", "T1105", "T1187"),
    models=(TEXT,),
    checklist_ref="4.17",
)
def win_url_shortcut_target(ctx: CheckContext) -> CheckOutcome:
    """Inspect URL/WorkingDirectory/ShowCommand of [InternetShortcut]."""
    text = cm.bounded(ctx.model(TEXT).text)
    evidence: list[Evidence] = []
    high = False
    for off, url in wc.section_values(text, "InternetShortcut", pt.URL_KEY):
        scheme_bad = bool(pt.DANGEROUS_SCHEME.match(url))
        path = url.split("?", 1)[0].split("#", 1)[0]
        exec_target = cm.is_exec_name(path)
        if not (scheme_bad or exec_target):
            continue
        remote = cm.unc_host(url) is not None or "davwwwroot" in url.lower()
        h = remote or exec_target
        high |= h
        evidence.append(cm.field_evidence("URL", url, location=_loc(off), raises=h))
    for off, wd in wc.section_values(text, "InternetShortcut", pt.WORKDIR_KEY):
        if wd.startswith("\\\\"):
            evidence.append(cm.field_evidence("WorkingDirectory", wd, location=_loc(off)))
    if evidence:
        for off, sc in wc.section_values(text, "InternetShortcut", pt.SHOWCMD_KEY):
            if sc.strip() == "7":
                evidence.append(cm.field_evidence("ShowCommand", sc, location=_loc(off)))
    return cm.outcome(
        evidence,
        default=Severity.MEDIUM,
        severity=Severity.HIGH if high else None,
        reason="target is a UNC/WebDAV location or an executable" if high else None,
    )
