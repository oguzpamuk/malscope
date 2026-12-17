"""GEN-005: Homoglyph or mixed script in the extension (catalog 8.1).

What: every character of the final extension is classified with
``unicodedata.name``. A Cyrillic, Greek or full-width character that looks
like a Latin letter (Cyrillic a/e/o/p/c/x, Greek omicron/epsilon, full-width e/x) is a hit, as is a
word of the name mixing Latin with Cyrillic/Greek letters. When the
confusable-folded (NFKC + skeleton) extension is in ``EXEC_EXT`` that fact is
added as evidence.

Why: the CVE-2025-0411 campaign used homoglyph extensions in nested archives
(CL 9.1, 4.12).

Severity: medium (no escalation in the catalog).

FP: low - Cyrillic names do not trigger while the extension is plain Latin.
"""

from __future__ import annotations

import re
import unicodedata
from typing import Final

from malscope.checks.gen._base import ev, finish
from malscope.checks.gen._magic import EXEC_EXT
from malscope.checks.gen._names import SYNTHETIC_NAME_DETAIL, last_ext, name_is_synthetic, raw_name
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import EvidenceForm, ScoreCategory, Severity

#: Confusable -> Latin skeleton (small, explicit table; CL 4.12).
SKELETON: Final[dict[str, str]] = {
    "\u0430": "a",  # cyrillic small letter a
    "\u0435": "e",  # cyrillic small letter ie
    "\u043e": "o",  # cyrillic small letter o
    "\u0440": "p",  # cyrillic small letter er
    "\u0441": "c",  # cyrillic small letter es
    "\u0445": "x",  # cyrillic small letter ha
    "\u0443": "y",  # cyrillic small letter u
    "\u0456": "i",  # cyrillic small letter byelorussian-ukrainian i
    "\u0458": "j",  # cyrillic small letter je
    "\u0455": "s",  # cyrillic small letter dze
    "\u0501": "d",  # cyrillic small letter komi de
    "\u04cf": "l",  # cyrillic small letter palochka
    "\u043a": "k",  # cyrillic small letter ka
    "\u043c": "m",  # cyrillic small letter em
    "\u0442": "t",  # cyrillic small letter te
    "\u0432": "b",  # cyrillic small letter ve
    "\u043d": "h",  # cyrillic small letter en
    "\u0410": "a",  # cyrillic capital letter a
    "\u0415": "e",  # cyrillic capital letter ie
    "\u041e": "o",  # cyrillic capital letter o
    "\u0420": "p",  # cyrillic capital letter er
    "\u0421": "c",  # cyrillic capital letter es
    "\u0425": "x",  # cyrillic capital letter ha
    "\u041a": "k",  # cyrillic capital letter ka
    "\u041c": "m",  # cyrillic capital letter em
    "\u0422": "t",  # cyrillic capital letter te
    "\u0412": "b",  # cyrillic capital letter ve
    "\u041d": "h",  # cyrillic capital letter en
    "\u03bf": "o",  # greek small letter omicron
    "\u03b5": "e",  # greek small letter epsilon
    "\u03b1": "a",  # greek small letter alpha
    "\u03b9": "i",  # greek small letter iota
    "\u03ba": "k",  # greek small letter kappa
    "\u03bd": "v",  # greek small letter nu
    "\u03c1": "p",  # greek small letter rho
    "\u03c4": "t",  # greek small letter tau
    "\u03c5": "u",  # greek small letter upsilon
    "\u03c7": "x",  # greek small letter chi
    "\u039f": "o",  # greek capital letter omicron
    "\u0395": "e",  # greek capital letter epsilon
    "\u0391": "a",  # greek capital letter alpha
    "\u0399": "i",  # greek capital letter iota
    "\u039a": "k",  # greek capital letter kappa
    "\u039d": "n",  # greek capital letter nu
    "\u03a1": "p",  # greek capital letter rho
    "\u03a4": "t",  # greek capital letter tau
    "\u03a7": "x",  # greek capital letter chi
}
_SCRIPTS: Final = ("CYRILLIC", "GREEK", "FULLWIDTH")
_WORD: Final = re.compile(r"[^\W\d_]{2,64}")


def _script(ch: str) -> str | None:
    try:
        name = unicodedata.name(ch)
    except ValueError:
        return None
    if name.startswith("LATIN"):
        return "LATIN"
    return next((s for s in _SCRIPTS if name.startswith(s)), None)


def skeleton(text: str) -> str:
    """Fold full-width forms (NFKC) and the confusable table to a Latin skeleton."""
    return "".join(SKELETON.get(ch, ch) for ch in unicodedata.normalize("NFKC", text)).lower()


@check(
    id="GEN-005",
    title="Extension uses homoglyphs or mixed scripts",
    description=(
        "Look-alike Cyrillic, Greek or full-width characters in the extension (or mixed "
        "scripts inside one word of the name) disguise the real extension (CL 4.12, 9.1)."
    ),
    recommendation=(
        "Compare the folded extension with the real type; treat look-alike executable "
        "extensions as delivery lures."
    ),
    applies_to=("*",),
    default_severity=Severity.MEDIUM,
    score_category=ScoreCategory.DELIVERY,
    attack=("T1036",),
    checklist_ref="4.12, 9.1",
)
def gen_homoglyph_extension(ctx: CheckContext) -> CheckOutcome:
    """Hit on look-alike characters in the extension or mixed-script words."""
    if name_is_synthetic(ctx):  # ANL-02: never on pipeline-made names
        return CheckOutcome.not_applicable(SYNTHETIC_NAME_DETAIL)
    name = raw_name(ctx)[:1024]
    ext = last_ext(name) or ""
    evidence = []
    for ch in dict.fromkeys(ext[1:]):
        script = _script(ch)
        if script in _SCRIPTS:
            evidence.append(
                ev(EvidenceForm.FIELD, f"extension char U+{ord(ch):04X} {unicodedata.name(ch)}")
            )
    stem = name[: len(name) - len(ext)] if ext else name
    for word in _WORD.findall(stem):
        scripts = {_script(c) for c in word} - {None}
        if "LATIN" in scripts and scripts & {"CYRILLIC", "GREEK"}:
            evidence.append(ev(EvidenceForm.FIELD, f"mixed-script word: {word}"))
    if evidence:
        folded = skeleton(ext)
        if folded != ext.lower() and folded in EXEC_EXT:
            evidence.append(ev(EvidenceForm.FIELD, f"folded extension {folded} is executable"))
    return finish(evidence)
