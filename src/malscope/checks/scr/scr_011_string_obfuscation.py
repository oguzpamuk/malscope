"""SCR-011: String obfuscation techniques (catalog 8.12, CL 6.4 OB-10).

What/why: counts distinct techniques: (a) char-code arrays >= 20, (b) string
reversal, (c) ``-f`` format reordering, (d) >= 10 in-word backticks, (e)
mixed-case PowerShell cmdlets (>= 4 case changes and >= 3 letters off the
canonical/lower/upper spelling, so ``Invoke-WebRequest`` is not counted;
ANL-07), (f) BAT ``%v:~a,b%`` >= 10, (g) BAT ``^`` escapes >= 20, (h)
javascript-obfuscator signature (``_0x`` names >= 20 + array rotation), (i)
Invoke-Obfuscation traces, (j) a line >= 5000 chars (never counts alone:
minify != obfuscate), (k) >= 30 % random identifiers (>= 10 chars, vowel ratio < 20 %), (l) JSFuck.

Severity: low (>= 1 technique besides j); medium at >= 3; high at >= 5 or a
known obfuscator signature (h, l). ``html_script`` thresholds are +1.

FP: medium - minified web JS (hence +1 for html_script and (j) alone ignored).
"""

from __future__ import annotations

from itertools import pairwise
from typing import Final

from malscope.checks.scr import _common as cm
from malscope.checks.scr import _patterns as pt
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import EvidenceForm, ScoreCategory, Severity
from malscope.core.filetypes import FileType
from malscope.core.modelkeys import SCRIPT
from malscope.core.models import Evidence

_VOWELS = frozenset("aeiouAEIOU")
_SIGNATURES = frozenset({"h", "l"})


#: Canonical spellings of ``OBF_KNOWN_CMDLET`` words (ANL-07).
CANONICAL: Final = {
    w.lower(): w
    for w in (
        "Invoke-Expression",
        "Invoke-WebRequest",
        "New-Object",
        "DownloadString",
        "Start-Process",
        "FromBase64String",
        "Invoke-Command",
        "Set-Variable",
        "Get-Variable",
    )
}
#: Letters whose case differs from every normal spelling (technique (e)).
MIN_CASE_DEVIATION: Final = 3


def _case_changes(word: str) -> int:
    letters = [ch for ch in word if ch.isalpha()]
    return sum(1 for a, b in pairwise(letters) if a.isupper() != b.isupper())


def case_deviation(word: str) -> int:
    """Letters differing in case from the closest normal spelling (ANL-07).

    Normal spellings are the canonical PascalCase form, all lower and all upper
    case; ``Invoke-WebRequest`` and ``invoke-webrequest`` score 0,
    ``iNvOkE-wEbReQuEsT`` scores 8.
    """
    forms = [word.lower(), word.upper()]
    canonical = CANONICAL.get(word.lower())
    if canonical is not None and len(canonical) == len(word):
        forms.append(canonical)
    return min(sum(1 for a, b in zip(word, f, strict=True) if a != b) for f in forms)


def _random_ratio(text: str) -> tuple[int, int]:
    idents = {m.group(0) for m in pt.OBF_IDENT.finditer(text[: 1 << 20])}
    rnd = sum(1 for i in idents if sum(ch in _VOWELS for ch in i) / len(i) < 0.2)
    return rnd, len(idents)


def _techniques(text: str) -> dict[str, str]:
    found: dict[str, str] = {}
    chars = len(pt.OBF_CHARCODE.findall(text))
    fcc = max((m.group(1).count(",") + 1 for m in pt.OBF_FROMCHARCODE.finditer(text)), default=0)
    if chars >= 20 or fcc >= 20:
        found["a"] = f"char-code elements={max(chars, fcc)}"
    if m := pt.OBF_REVERSE.search(text):
        found["b"] = m.group(0)[:120]
    if m := pt.OBF_FORMAT.search(text):
        found["c"] = m.group(0)[:120]
    if (n := len(pt.OBF_BACKTICK.findall(text))) >= 10:
        found["d"] = f"in-word backticks={n}"
    for w in pt.OBF_WORD.finditer(text):
        word = w.group(0)
        if (
            pt.OBF_KNOWN_CMDLET.fullmatch(word)
            and _case_changes(word) >= 4
            and case_deviation(word) >= MIN_CASE_DEVIATION
        ):
            found["e"] = word
            break
    found.update(_techniques_b(text))
    return found


def _techniques_b(text: str) -> dict[str, str]:
    found: dict[str, str] = {}
    if (n := len(pt.OBF_BAT_SUBSTR.findall(text))) >= 10:
        found["f"] = f"substring expansions={n}"
    if (n := len(pt.OBF_CARET.findall(text))) >= 20:
        found["g"] = f"caret escapes={n}"
    if len(pt.OBF_JSOBF_VAR.findall(text)) >= 20 and pt.OBF_JSOBF_ROT.search(text):
        found["h"] = "javascript-obfuscator _0x names + array rotation"
    if m := pt.OBF_INVOKE_OBF.search(text):
        found["i"] = m.group(0)[:120]
    if any(len(line) >= pt.OBF_LONG_LINE for line in text.splitlines()):
        found["j"] = f"line >= {pt.OBF_LONG_LINE} chars"
    rnd, total = _random_ratio(text)
    if total >= 5 and rnd / total >= 0.3:
        found["k"] = f"random identifiers={rnd}/{total}"
    for m in pt.OBF_JSFUCK.finditer(text):
        if "[]" in m.group(0) and "!+" in m.group(0):
            found["l"] = f"JSFuck run ({len(m.group(0))} chars)"
            break
    return found


@check(
    id="SCR-011",
    slug="SCR.OBFUSCATION.STRING",
    title="String obfuscation techniques",
    description=(
        "The script uses string obfuscation techniques (char-code arrays, reversal, format "
        "reordering, backticks, mixed case, BAT substrings/carets, obfuscator signatures, "
        "random identifiers, JSFuck). Severity grows with the number of distinct techniques. "
        "CL 4.5, 6.4 OB-10."
    ),
    recommendation="Review the normalized text; consider static deobfuscation before triage.",
    applies_to=("script_group",),
    default_severity=Severity.LOW,
    score_category=ScoreCategory.CAPABILITY,
    rule_ref="11.3/capability/layered_obfuscation",
    dedup_key="obfuscation",
    attack=("T1027.010",),
    models=(SCRIPT,),
    checklist_ref="4.5, 6.4 OB-10",
)
def scr_string_obfuscation(ctx: CheckContext) -> CheckOutcome:
    """Count distinct obfuscation techniques and grade them."""
    raw, _ = cm.script_texts(ctx)
    ctx.budget.check()
    found = _techniques(cm.bounded(raw))
    if not set(found) - {"j"}:
        return CheckOutcome.passed(patterns_evaluated=12)
    bump = 1 if ctx.real_type is FileType.HTML_SCRIPT else 0
    n = len(found)
    sev = Severity.LOW
    if n >= 5 + bump or _SIGNATURES & set(found):
        sev = Severity.HIGH
    elif n >= 3 + bump:
        sev = Severity.MEDIUM
    evidence: list[Evidence] = [
        Evidence(
            form=EvidenceForm.PATTERN,
            value=v,
            kind=cm.base_kind(ctx),
            pattern_id=f"SCR_OBF_{k.upper()}",
            raises_severity=sev is not Severity.LOW,
        )
        for k, v in sorted(found.items())
    ]
    evidence.append(cm.metric_evidence(f"techniques={n}", raises=sev is not Severity.LOW))
    sig = sorted(_SIGNATURES & set(found))
    reason = f"known obfuscator signature ({','.join(sig)})" if sig else f"{n} distinct techniques"
    return cm.outcome(
        evidence,
        default=Severity.LOW,
        severity=sev,
        reason=reason if sev is not Severity.LOW else None,
        patterns_evaluated=12,
    )
