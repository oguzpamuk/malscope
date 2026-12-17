"""PE-013: Credential access APIs (catalog 8.3).

What: at least one of ``CryptUnprotectData``, ``CredEnumerate``, ``CredRead``,
``LsaRetrievePrivateData``, ``SamIConnect``, ``MiniDumpWriteDump`` is imported
**and** the text view contains one of ``lsass``, ``Login Data``,
``logins.json``, ``wallet`` (same-artifact property, not a finding dependency).

Why: access to stored credentials (CL 6.9 CP-5).

Severity: medium; high when ``MiniDumpWriteDump`` is imported and ``lsass``
appears in the strings.

FP: medium (password managers, browsers, crash-dump tools).
"""

from __future__ import annotations

from malscope.checks.gen._base import finish
from malscope.checks.pe._patterns import (
    CRED_APIS,
    CRED_STRINGS_RE,
    api_set,
    import_evidence,
    import_map,
    present,
)
from malscope.checks.pe._text import string_hits
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import ScoreCategory, Severity
from malscope.core.modelkeys import PE, TEXT


@check(
    id="PE-013",
    title="Credential access APIs with credential-store strings",
    description=(
        "Credential/DPAPI/LSA/minidump APIs are imported and credential store names occur "
        "in the strings (CL 6.9 CP-5)."
    ),
    recommendation="Assume credential theft capability; review which stores are targeted.",
    applies_to=("pe_exe", "pe_dll"),
    default_severity=Severity.MEDIUM,
    score_category=ScoreCategory.CAPABILITY,
    rule_ref="11.3/capability/credential_theft",
    dedup_key="credential_theft",
    attack=("T1555", "T1003.001"),
    models=(PE, TEXT),
    checklist_ref="6.9 CP-5",
)
def pe_credential_apis(ctx: CheckContext) -> CheckOutcome:
    """Hit when credential APIs and credential-store strings co-occur."""
    pe = ctx.model(PE)
    imports = import_map(pe)
    used = present(imports, CRED_APIS)
    if not used:
        return CheckOutcome.passed()
    hits, str_ev = string_hits(ctx, (CRED_STRINGS_RE,))
    if not hits:
        return CheckOutcome.passed()
    escalate = bool(present(imports, api_set("MiniDumpWriteDump"))) and any(
        h.value.lower() == "lsass" for h in hits
    )
    return finish(
        import_evidence(imports, used, raises=escalate) + str_ev,
        severity=Severity.HIGH if escalate else None,
        reason="MiniDumpWriteDump imported and lsass referenced" if escalate else None,
    )
