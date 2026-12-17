"""Stub artifact checks TST-001..TST-010 (harmless; for pipeline tests only)."""

from __future__ import annotations

import os
import socket  # noqa: TID251 - used to prove the worker network guard (ST-50)
import time

from malscope.core import CheckContext, CheckOutcome, Evidence, FindingDraft, check
from malscope.core.enums import EvidenceForm, EvidenceKind, ScoreCategory, Severity
from malscope.core.modelkeys import PE, TEXT
from malscope.safety.regexes import PATTERNS

PATTERNS.register("TST_URL_01", r"https?://[a-z0-9./-]{1,200}", prefilter=("http",))

_COMMON = {
    "description": "Stub check used by WP-1 pipeline tests.",
    "recommendation": "None (test).",
    "score_category": ScoreCategory.CAPABILITY,
    "checklist_ref": "0.0",
}


@check(
    id="TST-001",
    title="Marker EVIL present",
    applies_to=("*",),
    models=(TEXT,),
    default_severity=Severity.MEDIUM,
    **_COMMON,
)
def tst_evil(ctx: CheckContext) -> CheckOutcome:
    """Hit on EVIL; URLs become IOC evidence."""
    text = ctx.model(TEXT).text
    evidence = []
    if "EVIL" in text:
        evidence.append(Evidence(EvidenceForm.STRING, "EVIL", offsets=(text.index("EVIL"),)))
        evidence.extend(
            Evidence(EvidenceForm.PATTERN, url, pattern_id="ioc.url", offsets=(off,))
            for off, url in ctx.patterns.search_text("TST_URL_01", text, ctx.budget)
        )
    return CheckOutcome.from_drafts(
        [FindingDraft(evidence=tuple(evidence))] if evidence else [], patterns_evaluated=1
    )


@check(
    id="TST-002",
    title="PE model available",
    applies_to=("pe_group",),
    models=(PE,),
    default_severity=Severity.LOW,
    **_COMMON,
)
def tst_pe(ctx: CheckContext) -> CheckOutcome:
    """Passes when the PE model parses."""
    ctx.model(PE)
    return CheckOutcome.passed()


@check(
    id="TST-003",
    title="Needs yara",
    applies_to=("*",),
    requires=("yara-python",),
    default_severity=Severity.LOW,
    **_COMMON,
)
def tst_yara(ctx: CheckContext) -> CheckOutcome:
    """Never runs without yara-python."""
    return CheckOutcome.passed(yara_rules_evaluated=50)


@check(
    id="TST-004",
    title="Raises on BOOM",
    applies_to=("*",),
    default_severity=Severity.LOW,
    **_COMMON,
)
def tst_boom(ctx: CheckContext) -> CheckOutcome:
    """Raise to exercise the error row."""
    if ctx.data.head(4) != b"CONT" and ctx.data.find(b"BOOM") >= 0:
        raise RuntimeError("boom\nforged-log-line")
    return CheckOutcome.passed()


@check(
    id="TST-005",
    title="Sleeps on SLEEPCHECK",
    applies_to=("*",),
    default_severity=Severity.LOW,
    **_COMMON,
)
def tst_sleep(ctx: CheckContext) -> CheckOutcome:
    """Exceed the per-check timeout."""
    if ctx.data.head(4) != b"CONT" and ctx.data.find(b"SLEEPCHECK") >= 0:
        time.sleep(3600)
    return CheckOutcome.passed()


@check(
    id="TST-006", title="Text only", applies_to=("text",), default_severity=Severity.INFO, **_COMMON
)
def tst_text_only(ctx: CheckContext) -> CheckOutcome:
    """Applies only to text."""
    return CheckOutcome.passed()


@check(
    id="TST-007",
    title="Specific EVIL",
    applies_to=("*",),
    models=(TEXT,),
    suppresses=("TST-001",),
    default_severity=Severity.HIGH,
    **_COMMON,
)
def tst_specific(ctx: CheckContext) -> CheckOutcome:
    """Specific detector that suppresses TST-001 on the same evidence."""
    if "SPECIFIC-EVIL" in ctx.model(TEXT).text:
        return CheckOutcome.hit(FindingDraft(evidence=(Evidence(EvidenceForm.STRING, "EVIL"),)))
    return CheckOutcome.passed()


@check(
    id="TST-008",
    title="Escalates on CRIT",
    applies_to=("*",),
    models=(TEXT,),
    default_severity=Severity.MEDIUM,
    **_COMMON,
)
def tst_crit(ctx: CheckContext) -> CheckOutcome:
    """Escalation with severity_reason."""
    if "CRIT" in ctx.model(TEXT).text:
        return CheckOutcome.hit(
            FindingDraft(
                evidence=(
                    Evidence(
                        EvidenceForm.STRING,
                        "CRIT",
                        kind=EvidenceKind.STATIC_CODE,
                        raises_severity=True,
                    ),
                ),
                severity=Severity.CRITICAL,
                severity_reason="CRIT marker present",
            )
        )
    return CheckOutcome.passed()


@check(
    id="TST-009",
    title="Secret env visible",
    applies_to=("*",),
    default_severity=Severity.CRITICAL,
    **_COMMON,
)
def tst_env(ctx: CheckContext) -> CheckOutcome:
    """ST-68: hit if any secret/proxy variable is visible in the worker."""
    leaked = sorted(
        k
        for k in os.environ
        if k.upper().startswith(("ANTHROPIC", "MALSCOPE_AI", "HTTPS_PROXY", "HTTP_PROXY"))
    )
    if leaked:
        return CheckOutcome.hit(
            FindingDraft(evidence=(Evidence(EvidenceForm.FIELD, ",".join(leaked)),))
        )
    return CheckOutcome.passed()


@check(
    id="TST-010",
    title="Network reachable",
    applies_to=("*",),
    default_severity=Severity.CRITICAL,
    **_COMMON,
)
def tst_net(ctx: CheckContext) -> CheckOutcome:
    """ST-50: hit if a socket can be created inside the worker."""
    try:
        sock = socket.socket()
    except PermissionError:
        return CheckOutcome.passed()
    sock.close()
    return CheckOutcome.hit(
        FindingDraft(evidence=(Evidence(EvidenceForm.FIELD, "socket created"),))
    )
