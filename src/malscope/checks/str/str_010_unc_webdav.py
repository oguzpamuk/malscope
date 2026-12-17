r"""STR-010: UNC or WebDAV path (NTLM leak risk) (catalog 8.2).

What: ``\\host[@SSL][@port]\share...`` paths, host-qualified ``file://``
URLs and ``DavWWWRoot``. NetBIOS-only hosts without a dot
(``\\fileserver\share``), ``\\.\`` / ``\\?\`` device paths, ``localhost`` and
hosts matching the ``internal_suffixes`` parameter are treated as internal and
not counted.

Why: an external UNC/WebDAV reference can leak NTLM hashes when the file is
opened or pull a remote payload (CL 4.17, 4.10).

Severity: medium; high when the target is an external IP/domain and the path
uses ``@SSL``, ``DavWWWRoot`` or ``@80``.

FP: medium (internal FQDN shares; excluded via ``internal_suffixes``).
"""

from __future__ import annotations

import re

from malscope.checks.gen._base import finish
from malscope.checks.gen._text import hit_evidence, search_all, text_index
from malscope.checks.str import _patterns as sp
from malscope.checks.str._common import is_external_ip
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import ScoreCategory, Severity
from malscope.core.modelkeys import TEXT

_UNC_HOST = re.compile(r"^\\\\([^\\@]{1,253})")
_FILE_HOST = re.compile(r"^file://([^/@:]{1,253})", re.IGNORECASE)
_IP = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")


def host_of(value: str) -> str | None:
    """Return the host of a UNC path or ``file://`` URL."""
    m = _UNC_HOST.match(value) or _FILE_HOST.match(value)
    return m.group(1).lower() if m else None


def is_external_host(host: str, internal: tuple[str, ...]) -> bool:
    """External = public IP, or dotted name outside the internal suffixes."""
    if _IP.match(host):
        return is_external_ip(host)
    if "." not in host.strip(".") or host in ("localhost",) or not host.strip("."):
        return False
    return not any(host == s or host.endswith("." + s.lstrip(".")) for s in internal)


@check(
    id="STR-010",
    title="UNC or WebDAV path to an external host",
    description=(
        "A UNC/WebDAV reference to a non-internal host can leak NTLM credentials or fetch "
        "remote content when the file is processed (CL 4.17, 4.10)."
    ),
    recommendation="Block outbound SMB/WebDAV to the host; record it as a network IOC.",
    applies_to=("*",),
    default_severity=Severity.MEDIUM,
    score_category=ScoreCategory.CAPABILITY,
    attack=("T1187", "T1105"),
    models=(TEXT,),
    checklist_ref="4.17, 4.10",
    params={"internal_suffixes": ()},
)
def str_unc_webdav(ctx: CheckContext) -> CheckOutcome:
    """Hit on external UNC/file URLs and DavWWWRoot."""
    idx = text_index(ctx.model(TEXT))
    raw = ctx.settings.params.get(ctx.check_id or "STR-010", {}).get("internal_suffixes", ())
    internal = tuple(str(s).lower() for s in raw) if isinstance(raw, list | tuple) else ()
    evidence = []
    escalate = False
    for h in search_all(idx, (sp.UNC, sp.FILE_URL, sp.DAV), ctx):
        if h.pattern_id == sp.DAV.id:
            evidence.append(hit_evidence(idx, h, ctx))
            continue
        host = host_of(h.value)
        if host is None or not is_external_host(host, internal):
            continue
        upper = h.value.upper()
        raises = "@SSL" in upper or "DAVWWWROOT" in upper or "@80" in upper
        escalate |= raises
        evidence.append(hit_evidence(idx, h, ctx, raises=raises))
    return finish(
        evidence,
        severity=Severity.HIGH if escalate else None,
        reason="external WebDAV target (@SSL/DavWWWRoot/@80)" if escalate else None,
    )
