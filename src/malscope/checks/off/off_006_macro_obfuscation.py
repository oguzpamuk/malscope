"""OFF-006: Macro obfuscation indicators (catalog 8.7).

What/why: distinct techniques counted: (a) ``Chr()`` >= 20, (b)
``StrReverse(``, (c) ``Replace(`` >= 10, (d) >= 50 ``&`` concatenations on one
line, (e) ``CallByName``, (f) hex/base64 literal >= 200 chars, (g) >= 50 % of
declared names random (>= 15 letters, vowel ratio < 20 %), (h) ``Environ(``,
(i) payload kept in form/document properties (``.Caption``, ``.Tag``,
``.ControlTipText``, ``ActiveDocument.Variables``, ``CustomDocumentProperties``).

Severity: medium; high when >= 3 distinct techniques.

FP: medium - a single technique is common in legitimate macros.
"""

from __future__ import annotations

from malscope.checks.off import _common as oc
from malscope.checks.off import _patterns as pt
from malscope.checks.scr import _common as cm
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import ScoreCategory, Severity
from malscope.core.models import Evidence

_VOWELS = frozenset("aeiouAEIOU")


def _techniques(code: str) -> dict[str, tuple[str, int | None]]:
    found: dict[str, tuple[str, int | None]] = {}
    chr_hits = pt.OBF_CHR.findall(code)
    if len(chr_hits) >= 20:
        found["a"] = (f"Chr() calls={len(chr_hits)}", None)
    for key, regex in (
        ("b", pt.OBF_STRREVERSE),
        ("e", pt.OBF_CALLBYNAME),
        ("h", pt.OBF_ENVIRON),
        ("i", pt.OBF_HIDDEN_STORE),
    ):
        if m := regex.search(code):
            found[key] = (m.group(0), m.start())
    if (n := len(pt.OBF_REPLACE.findall(code))) >= 10:
        found["c"] = (f"Replace() calls={n}", None)
    amp = max((line.count("&") for line in code.splitlines()), default=0)
    if amp >= 50:
        found["d"] = (f"concatenations on one line={amp}", None)
    if m := pt.OBF_LONG_LITERAL.search(code):
        found["f"] = (m.group(0)[:64] + f"... ({len(m.group(0))} chars)", m.start())
    names = {m.group("n") for m in pt.OBF_DIM.finditer(code)}
    rnd = [
        n
        for n in names
        if pt.OBF_RANDOM_NAME.fullmatch(n) and sum(ch in _VOWELS for ch in n) / len(n) < 0.2
    ]
    if names and len(rnd) / len(names) >= 0.5:
        found["g"] = (f"random names={len(rnd)}/{len(names)}", None)
    return found


@check(
    id="OFF-006",
    slug="OFF.VBA.OBFUSCATION",
    title="Macro obfuscation indicators",
    description=(
        "The VBA code uses obfuscation techniques (Chr chains, StrReverse, Replace chains, "
        "massive concatenation, CallByName, long encoded literals, random names, Environ, "
        "payload in form/document properties). Escalated at three or more techniques. CL 4.6 B."
    ),
    recommendation="Deobfuscate statically; review strings rebuilt by the techniques.",
    applies_to=("office", "vba_source"),
    default_severity=Severity.MEDIUM,
    score_category=ScoreCategory.CAPABILITY,
    rule_ref="11.3/capability/layered_obfuscation",
    dedup_key="obfuscation",
    attack=("T1027", "T1140"),
    checklist_ref="4.6 B",
    params={"min_techniques_high": 3},
)
def off_macro_obfuscation(ctx: CheckContext) -> CheckOutcome:
    """Count distinct techniques across visible modules."""
    evidence: list[Evidence] = []
    techniques: set[str] = set()
    for src in oc.vba_sources(ctx):
        ctx.budget.check()
        for key, (value, off) in sorted(_techniques(cm.bounded(src.code)).items()):
            techniques.add(key)
            evidence.append(oc.vba_evidence(src, cm.Match(f"OFF_OBF_{key.upper()}", value, off)))
    esc = len(techniques) >= ctx.param("min_techniques_high", 3)
    if evidence:
        evidence.append(
            cm.metric_evidence(
                f"techniques={len(techniques)} ({','.join(sorted(techniques))})", raises=esc
            )
        )
    return cm.outcome(
        evidence,
        default=Severity.MEDIUM,
        severity=Severity.HIGH if esc else None,
        reason=f"{len(techniques)} distinct obfuscation techniques" if esc else None,
        patterns_evaluated=9,
    )
