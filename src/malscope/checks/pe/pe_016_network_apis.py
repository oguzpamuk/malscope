"""PE-016: Download and network APIs (catalog 8.3).

What: network APIs ``InternetOpen``, ``InternetOpenUrl``, ``InternetReadFile``,
``HttpSendRequest``, ``WinHttp*``, ``URLDownloadToFile``, ``WSAStartup`` +
``connect``/``send``/``recv``, ``DnsQuery_*``. Execution APIs:
``ShellExecute``, ``CreateProcess``, ``WinExec``.

Why: network access is ordinary (low); download + execute is the downloader
profile (PRD FR-27: ``URLDownloadToFile -> medium``) (CL 14.2).

Severity: low; medium for ``URLDownloadToFile`` or
(``InternetOpenUrl``/``WinHttpOpenRequest`` + an execution API).

FP: high (low), medium (medium).
"""

from __future__ import annotations

from malscope.checks.gen._base import finish
from malscope.checks.pe._patterns import (
    DOWNLOAD_URL,
    EXEC_APIS,
    NET_APIS,
    NET_PREFIXES,
    SOCKET_INIT,
    SOCKET_IO,
    api_set,
    import_evidence,
    import_map,
    present,
)
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import ScoreCategory, Severity
from malscope.core.modelkeys import PE
from malscope.core.parsed import PeImport


def network_apis(imports: dict[str, PeImport]) -> set[str]:
    """Normalised network API names present in ``imports`` (shared with PE-012)."""
    names = present(imports, NET_APIS)
    names |= {n for n in imports if n.startswith(NET_PREFIXES)}
    if present(imports, SOCKET_INIT) and present(imports, SOCKET_IO):
        names |= present(imports, SOCKET_INIT) | present(imports, SOCKET_IO)
    return names


@check(
    id="PE-016",
    title="Download and network APIs",
    description=(
        "Network APIs are imported; together with URL download or execution APIs they "
        "form a downloader profile (CL 14.2)."
    ),
    recommendation="Extract URLs/hosts from strings (STR-001) and check them.",
    applies_to=("pe_exe", "pe_dll"),
    default_severity=Severity.LOW,
    score_category=ScoreCategory.CAPABILITY,
    rule_ref="11.3/capability/download_cradle",
    dedup_key="download_exec",
    attack=("T1105", "T1071.001"),
    models=(PE,),
    checklist_ref="14.2",
)
def pe_network_apis(ctx: CheckContext) -> CheckOutcome:
    """Hit on network APIs; escalate on download (+ execute) patterns."""
    pe = ctx.model(PE)
    imports = import_map(pe)
    net = network_apis(imports)
    if not net:
        return CheckOutcome.passed()
    execs = present(imports, EXEC_APIS)
    url_dl = present(imports, api_set("URLDownloadToFile"))
    dl_exec = present(imports, DOWNLOAD_URL) | {n for n in imports if n == "winhttpopenrequest"}
    escalate = bool(url_dl) or bool(dl_exec and execs)
    trigger = url_dl | ((dl_exec | execs) if dl_exec and execs else set())
    return finish(
        import_evidence(imports, net - trigger) + import_evidence(imports, trigger, raises=True),
        severity=Severity.MEDIUM if escalate else None,
        reason="download (and execute) API pattern" if escalate else None,
    )
