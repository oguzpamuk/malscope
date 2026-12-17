r"""WIN-003: .library-ms / .searchConnector-ms remote location (catalog 8.15).

What/why: XML ``<url>``, ``<simpleLocation>``, ``<searchConnectorDescription>``
values such as ``\\\\host``, ``\\\\host@SSL``, ``DavWWWRoot`` or ``https?://``
with an external host. CVE-2025-24054 and WebDAV delivery chains.

Severity: high.

FP: low.
"""

from __future__ import annotations

from malscope.checks.scr import _common as cm
from malscope.checks.win import _patterns as pt
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import LocationKind, ScoreCategory, Severity
from malscope.core.modelkeys import TEXT
from malscope.core.models import Location


def _host(value: str) -> str | None:
    v = value.strip()
    if v.lower().startswith(("http://", "https://")):
        return v.split("//", 1)[1].split("/", 1)[0].split(":", 1)[0].split("@", 1)[0]
    return cm.unc_host(v)


@check(
    id="WIN-003",
    slug="WIN.LIBRARY.REMOTE_LOCATION",
    title=".library-ms/.searchConnector-ms remote location",
    description=(
        "The library/search connector points to an external UNC/WebDAV/HTTP location "
        "(CVE-2025-24054 class, WebDAV delivery). CL 4.17, 9.2."
    ),
    recommendation="Block the remote host; check for WebDAV/NTLM traffic.",
    applies_to=("library_ms", "searchconnector_ms"),
    default_severity=Severity.HIGH,
    score_category=ScoreCategory.CAPABILITY,
    dedup_key="ntlm_leak",
    suppresses=("STR-010",),
    attack=("T1187", "T1105"),
    models=(TEXT,),
    checklist_ref="4.17, 9.2",
)
def win_library_remote(ctx: CheckContext) -> CheckOutcome:
    """Remote external locations in library XML."""
    text = cm.bounded(ctx.model(TEXT).text)
    evidence = []
    for m in pt.LIB_LOCATIONS.finditer(text):
        value = m.group("v").strip()
        if not pt.REMOTE_LOCATION.search(value):
            continue
        host = _host(value)
        if host and cm.host_is_external(host, ctx.settings.ioc_allowlist):
            evidence.append(
                cm.field_evidence(
                    m.group("tag"),
                    value,
                    location=Location(kind=LocationKind.OFFSET, offset=m.start("v")),
                )
            )
    return cm.outcome(evidence, default=Severity.HIGH)
