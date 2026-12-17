"""NET-006: Embedded configuration - SMTP / FTP credentials or webhook (catalog 8.4).

What: ``#US`` strings contain an SMTP host (``smtp.<domain>``) + port
(587/465/25) + an e-mail address + a password-like value, or
``ftp://user:pass@host``, or STR-005 tokens/webhooks - **and** a
``System.Net.Mail.SmtpClient`` or ``NetworkCredential`` member/type
reference exists. ``DotnetModel`` does not group user strings per type, so the
whole ``#US`` heap is used. Passwords and tokens are masked; token evidence
uses the STR-005 formatter so STR-005 is suppressed on equal evidence.

Why: hard-coded exfiltration credentials are stealer configuration (CL 4.2).

Severity: high.

FP: low.

Suppresses: STR-005 (same token).
"""

from __future__ import annotations

import re

from malscope.checks.gen._base import ev, finish
from malscope.checks.net._common import member_key
from malscope.checks.str import _patterns as sp
from malscope.checks.str._common import secret_value
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import EvidenceForm, EvidenceKind, ScoreCategory, Severity
from malscope.core.modelkeys import DOTNET
from malscope.core.models import Evidence

_SMTP = re.compile(r"\Asmtp\.[a-z0-9.-]{3,253}\Z", re.I)
_PORT = re.compile(r"\A(?:587|465|25)\Z")
_EMAIL = re.compile(r"\A[\w.+-]{1,64}@[\w-]{1,63}(?:\.[\w-]{1,63}){1,8}\Z")
_FTP = re.compile(r"ftp://([^:/\s@]{1,64}):([^@\s]{1,128})@[\w.-]{1,253}", re.I)
_PASSWORD = re.compile(r"\A(?=[^\s]{6,64}\Z)(?=.*[A-Za-z])(?=.*[\d\W]).*\Z")


@check(
    id="NET-006",
    title="Embedded SMTP/FTP credentials or messaging webhook",
    description=(
        "User strings hold mail/FTP server credentials or a bot token/webhook together "
        "with mail/credential API references - an exfiltration configuration (CL 4.2)."
    ),
    recommendation="Report the account/webhook for takedown; rotate any exposed credentials.",
    applies_to=("dotnet",),
    default_severity=Severity.HIGH,
    score_category=ScoreCategory.CAPABILITY,
    rule_ref="11.3/capability/credential_theft",
    dedup_key="exfil_channel",
    suppresses=("STR-005",),
    attack=("T1048.003", "T1567"),
    models=(DOTNET,),
    checklist_ref="4.2",
)
def net_embedded_credentials(ctx: CheckContext) -> CheckOutcome:
    """Hit on credential/webhook configuration next to SmtpClient/NetworkCredential."""
    model = ctx.model(DOTNET)
    refs = [member_key(r) for r in (*model.member_refs, *model.type_refs)]
    if not any("smtpclient" in r or "networkcredential" in r for r in refs):
        return CheckOutcome.passed()
    strings = [s for s in model.user_strings if len(s) <= 4096]
    evidence: list[Evidence] = []
    hosts = [s for s in strings if _SMTP.match(s)]
    ports = [s for s in strings if _PORT.match(s)]
    emails = [s for s in strings if _EMAIL.match(s)]
    used = set(hosts) | set(ports) | set(emails)
    passwords = [s for s in strings if s not in used and _PASSWORD.match(s)]
    if hosts and ports and emails and passwords:
        evidence += [
            ev(EvidenceForm.STRING, f"smtp host={h}", kind=EvidenceKind.STATIC_STRING)
            for h in hosts[:3]
        ]
        evidence.append(
            ev(EvidenceForm.STRING, f"smtp port={ports[0]}", kind=EvidenceKind.STATIC_STRING)
        )
        evidence += [
            ev(EvidenceForm.STRING, f"account={e}", kind=EvidenceKind.STATIC_STRING)
            for e in emails[:3]
        ]
        evidence.append(
            ev(
                EvidenceForm.STRING,
                f"password=<secret:{len(passwords[0])}>",
                kind=EvidenceKind.STATIC_STRING,
            )
        )
    for s in strings:
        m = _FTP.search(s)
        if m:
            masked = s[: m.start(2)] + f"<secret:{len(m.group(2))}>" + s[m.end(2) :]
            evidence.append(ev(EvidenceForm.STRING, masked, kind=EvidenceKind.STATIC_STRING))
        for pat in sp.EXFIL_TOKENS:
            t = pat.search(s)
            if t:
                evidence.append(
                    ev(
                        EvidenceForm.PATTERN,
                        secret_value(pat.id, t.group(0)),
                        kind=EvidenceKind.STATIC_STRING,
                        pattern_id=pat.id,
                    )
                )
    return finish(evidence)
