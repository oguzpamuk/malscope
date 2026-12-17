"""STR-004: URL on a legitimate service suitable for payload hosting (catalog 8.2).

What: URLs on the ``IOC_LEGIT_ABUSE`` host list (``pastebin.com/raw``,
``paste.ee``, ``rentry.co``, ``raw.githubusercontent.com``, gists, Discord CDN
attachments, ``transfer.sh``, ``temp.sh``, ``file.io``, ``anonfiles``,
``*.workers.dev``, ``*.pages.dev``, ``*.r2.dev``, IPFS gateways,
``dweb.link``, Google Drive/Docs ``/uc``, Dropbox ``/s/``, Firebase storage,
Bitbucket downloads). The **full URL** is the IOC (CL 7.2).

Why: payloads are hosted on legitimate services that cannot be blocked at
domain level, so the URL matters.

Severity: low; medium when the URL path ends with an executable/archive
extension or contains ``/raw/``.

FP: high (very common legitimate use) - hence the low base severity.
"""

from __future__ import annotations

from typing import Final
from urllib.parse import urlsplit

from malscope.checks.gen._base import finish
from malscope.checks.gen._magic import EXEC_EXT
from malscope.checks.gen._text import hit_evidence, search_all, text_index
from malscope.checks.str import _patterns as sp
from malscope.checks.str._common import refang
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import ScoreCategory, Severity
from malscope.core.modelkeys import TEXT

_ARCHIVE_EXT: Final = frozenset(
    {".zip", ".rar", ".7z", ".gz", ".tgz", ".tar", ".cab", ".bin", ".dat"}
)


def risky_path(url: str) -> bool:
    """True if the URL path ends in an executable/archive extension or has ``/raw/``."""
    try:
        path = urlsplit(url if "://" in url else "https://" + url).path.lower()
    except ValueError:
        return False
    if "/raw/" in path or path.endswith("/raw"):
        return True
    dot = path.rfind(".")
    ext = path[dot:] if dot > path.rfind("/") else ""
    return ext in EXEC_EXT or ext in _ARCHIVE_EXT


@check(
    id="STR-004",
    title="URL on a legitimate service often abused for payload hosting",
    description=(
        "A URL points to a paste, file-sharing, CDN or serverless platform frequently used "
        "to host payloads that cannot be blocked by domain (CL 7.2, 4.21)."
    ),
    recommendation="Record the full URL as IOC; check what it served at the time of delivery.",
    applies_to=("*",),
    default_severity=Severity.LOW,
    score_category=ScoreCategory.CAPABILITY,
    attack=("T1102", "T1105"),
    models=(TEXT,),
    checklist_ref="7.2, 4.21",
)
def str_legit_service_abuse(ctx: CheckContext) -> CheckOutcome:
    """Hit on abuse-prone service URLs; escalate for executable or raw paths."""
    idx = text_index(ctx.model(TEXT))
    evidence = []
    escalate = False
    for h in search_all(idx, (sp.LEGIT_ABUSE,), ctx):
        url = refang(h.value).rstrip(".,;:)]")
        raises = risky_path(url)
        escalate |= raises
        evidence.append(hit_evidence(idx, h, ctx, value=url, raises=raises))
    return finish(
        evidence,
        severity=Severity.MEDIUM if escalate else None,
        reason=(
            "URL path ends with an executable/archive extension or is a raw paste"
            if escalate
            else None
        ),
    )
