"""PE-012: Keylogging and screen capture APIs (catalog 8.3).

What: categories with complete patterns - keyboard: ``SetWindowsHookEx`` or
``GetAsyncKeyState`` or ``RegisterRawInputDevices`` + ``GetRawInputData``
(``GetKeyState``/``GetKeyboardState`` are supporting evidence only); screen:
``BitBlt`` + ``GetDC``/``GetWindowDC`` + ``CreateCompatibleBitmap``;
clipboard: ``GetClipboardData`` + ``OpenClipboard``. At least one complete
category is required.

Why: user input and screen collection capability (CL 6.9 CP-5, 14.2).

Severity: medium; high when ``SetWindowsHookEx`` is combined with
``GetAsyncKeyState``/``GetKeyState``, or a keyboard hook with any PE-016
network API.

FP: medium (screen recorders, remote desktop, accessibility, games).
"""

from __future__ import annotations

from malscope.checks.gen._base import ev, finish
from malscope.checks.pe._patterns import (
    CLIPBOARD,
    KEY_STATE,
    KEYBOARD_HOOK,
    KEYBOARD_SUPPORT,
    RAW_INPUT,
    SCREEN,
    api_set,
    import_evidence,
    import_map,
    present,
)
from malscope.checks.pe.pe_016_network_apis import network_apis
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import EvidenceForm, EvidenceKind, ScoreCategory, Severity
from malscope.core.modelkeys import PE
from malscope.core.parsed import PeImport


def _all(imports: dict[str, PeImport], groups: tuple[frozenset[str], ...]) -> set[str]:
    hits = [present(imports, g) for g in groups]
    return set().union(*hits) if all(hits) else set()


@check(
    id="PE-012",
    title="Keylogging, screen or clipboard capture APIs",
    description=(
        "A complete keyboard-capture, screen-capture or clipboard API pattern is imported "
        "(CL 6.9 CP-5, 14.2)."
    ),
    recommendation="Check for exfiltration paths of the collected data.",
    applies_to=("pe_exe", "pe_dll"),
    default_severity=Severity.MEDIUM,
    score_category=ScoreCategory.CAPABILITY,
    rule_ref="11.3/capability/credential_theft",
    dedup_key="collection",
    attack=("T1056.001", "T1113"),
    models=(PE,),
    checklist_ref="6.9 CP-5, 14.2",
)
def pe_collection_apis(ctx: CheckContext) -> CheckOutcome:
    """Hit on complete collection categories; escalate on hook + key state or network."""
    pe = ctx.model(PE)
    imports = import_map(pe)
    hook = present(imports, KEYBOARD_HOOK)
    keyboard = hook | present(imports, api_set("GetAsyncKeyState")) | _all(imports, RAW_INPUT)
    categories = {
        "keyboard": keyboard | (present(imports, KEYBOARD_SUPPORT) if keyboard else set()),
        "screen": _all(imports, SCREEN),
        "clipboard": _all(imports, CLIPBOARD),
    }
    evidence = []
    for name, names in categories.items():
        if names:
            evidence.append(
                ev(EvidenceForm.PATTERN, f"collection category: {name}", kind=EvidenceKind.INFERRED)
            )
            evidence += import_evidence(imports, names)
    escalate = bool(hook) and bool(present(imports, KEY_STATE) or network_apis(imports))
    return finish(
        evidence,
        severity=Severity.HIGH if escalate and evidence else None,
        reason="keyboard hook combined with key-state or network APIs" if escalate else None,
    )
