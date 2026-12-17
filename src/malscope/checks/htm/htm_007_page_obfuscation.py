"""HTM-007: JS obfuscation and anti-analysis in a page (catalog 8.14).

What/why: classes (a) ``eval(atob(``, ``document.write(unescape|atob|
decodeURIComponent(``; (b) Dean Edwards packer; (c) anti-debug - ``debugger;``
>= 3, ``setInterval`` with ``debugger``, devtools size probes, F12 / context
menu blocking; (d) SCR-011 obfuscator signatures (javascript-obfuscator,
JSFuck). Phishing kits use these to resist analysis and scanning.

Severity: low; medium when >= 2 classes are present.

FP: medium - right-click blocking exists on legitimate sites.
"""

from __future__ import annotations

from malscope.checks.htm import _common as hc
from malscope.checks.htm import _patterns as pt
from malscope.checks.scr import _common as cm
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import ScoreCategory, Severity


@check(
    id="HTM-007",
    slug="HTM.OBFUSCATION.PAGE_JS",
    title="Page JavaScript obfuscation / anti-analysis",
    description=(
        "The page uses decode-and-eval, packers, anti-debugging/devtools detection or known "
        "obfuscator signatures. Escalated when two or more classes are present. CL 4.21."
    ),
    recommendation="Deobfuscate statically; expect hidden redirects or credential collection.",
    applies_to=("html", "svg", "html_script"),
    default_severity=Severity.LOW,
    score_category=ScoreCategory.CAPABILITY,
    rule_ref="11.3/capability/layered_obfuscation",
    dedup_key="obfuscation",
    suppresses=("SCR-011",),
    attack=("T1027", "T1622"),
    checklist_ref="4.21",
)
def htm_page_obfuscation(ctx: CheckContext) -> CheckOutcome:
    """Count obfuscation/anti-analysis classes."""
    text = hc.page_text(ctx)
    classes: dict[str, list[cm.Match]] = {}
    for cls, patterns in sorted(pt.OBF_CLASSES.items()):
        hits = cm.find_all(ctx, patterns, text, max_hits=3)
        if cls == "d":
            hits = [
                h
                for h in hits
                if h.pattern_id != "HTM_OBF_JSFUCK" or ("[]" in h.value and "!+" in h.value)
            ]
        if hits:
            classes[cls] = hits
    dbg = pt.DEBUGGER.findall(text)
    if len(dbg) >= 3:
        first = pt.DEBUGGER.search(text)
        classes.setdefault("c", []).append(
            cm.Match(
                "HTM_ANTI_DEBUGGER", f"debugger; x{len(dbg)}", first.start() if first else None
            )
        )
    esc = len(classes) >= 2
    evidence = [
        cm.match_evidence(ctx, m, text, location_kind=hc.LOC, raises=esc)
        for cls in sorted(classes)
        for m in cm.dedupe(classes[cls])
    ]
    return cm.outcome(
        evidence,
        default=Severity.LOW,
        severity=Severity.MEDIUM if esc else None,
        reason=f"{len(classes)} obfuscation/anti-analysis classes" if esc else None,
        patterns_evaluated=sum(len(p) for p in pt.OBF_CLASSES.values()) + 1,
    )
