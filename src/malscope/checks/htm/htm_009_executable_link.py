"""HTM-009: Link to an executable / script download (catalog 8.14).

What/why: a navigation/download target (``<a|area href>``, ``<form action>``,
``<iframe|embed|object src|data>``; never ``<script src>``, ``<link href>`` or
``<img src>`` - page resources are not downloads, ANL-08) whose path ends with ``.exe``,
``.scr``, ``.msi``, ``.js``, ``.vbs``, ``.hta``, ``.lnk``, ``.iso``, ``.img``,
``.vhd(x)``, ``.zip``, ``.rar``, ``.7z``, ``.bat``, ``.cmd``, ``.ps1``, ``.one``,
``.msix``, ``.appx`` (optionally followed by ``?``/``#``) on an external host;
``.js`` only counts with a ``download`` attribute (a linked library is not a
payload). Direct payload download from an HTML lure.

Severity: medium.

FP: medium - software download pages.
"""

from __future__ import annotations

from malscope.checks.htm import _patterns as pt
from malscope.checks.scr import _common as cm
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import ScoreCategory, Severity
from malscope.core.modelkeys import HTML


@check(
    id="HTM-009",
    slug="HTM.LINK.EXECUTABLE_DOWNLOAD",
    title="Link to executable/script download",
    description=(
        "The page links to an executable, script, archive or disk image on an external host. "
        "CL 4.21."
    ),
    recommendation="Collect the download URL as IOC and check what it serves.",
    applies_to=("html", "svg"),
    default_severity=Severity.MEDIUM,
    score_category=ScoreCategory.DELIVERY,
    attack=("T1204.002", "T1105"),
    models=(HTML,),
    checklist_ref="4.21",
    version="1.1.0",
)
def htm_executable_link(ctx: CheckContext) -> CheckOutcome:
    """External links whose path ends with an executable extension."""
    html = ctx.model(HTML)
    evidence = []
    for _tag, link, has_download in html.nav_links[:5000]:
        url = link.strip()
        if not url.lower().startswith(("http://", "https://", "//")):
            continue
        path = url.split("?", 1)[0].split("#", 1)[0]
        if path.lower().endswith(".js") and not has_download:
            continue
        if pt.EXEC_LINK.search(path):
            host = path.split("//", 1)[-1].split("/", 1)[0].split(":", 1)[0]
            if cm.host_is_external(host, ctx.settings.ioc_allowlist):
                evidence.append(cm.field_evidence("link", url))
    return cm.outcome(evidence, default=Severity.MEDIUM)
