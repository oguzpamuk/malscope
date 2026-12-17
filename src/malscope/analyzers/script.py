"""``script`` analyzer: pure-text normalisation (CAT 8.12 pre-processing, SEC-33).

Steps (bounded, iterative, never evaluating code):

1. PowerShell backtick escapes (`` `e `` -> ``e``) and BAT carets (``^``) removed.
2. Char-code expressions resolved to quoted literals: ``[char]65``,
   ``Chr(65)``/``ChrW(65)``, ``String.fromCharCode(65,66)``.
3. Adjacent string-literal concatenations folded: ``'a'+'b'``, ``"a" & "b"``.
"""

from __future__ import annotations

import re

from malscope.analyzers._common import parse_guard
from malscope.analyzers._register import register
from malscope.analyzers.base import AnalyzerInput, AnalyzerSpec
from malscope.analyzers.text import decode_full_text
from malscope.analyzers.typedetect.script_lang import score_script
from malscope.core.filetypes import GROUPS, FileType
from malscope.core.modelkeys import SCRIPT
from malscope.core.parsed import ScriptModel

__all__ = ["analyze_script", "normalize_script"]

_MAX_NORM = 8 * 1024 * 1024
_BACKTICK = re.compile(r"`(?=[A-Za-z0-9])")
_CARET = re.compile(r"\^(?=[A-Za-z0-9%/\\:.\-])")
_PS_CHAR = re.compile(r"\[char\]\s{0,4}(?:\(\s{0,4}(\d{1,5})\s{0,4}\)|(\d{1,5}))", re.IGNORECASE)
_VB_CHR = re.compile(r"\bChr[WB$]?\s{0,4}\(\s{0,4}(\d{1,5})\s{0,4}\)", re.IGNORECASE)
_JS_FCC = re.compile(
    r"String\.fromCharCode\(\s{0,4}((?:\d{1,5}\s{0,4},\s{0,4}){0,4096}\d{1,5})\s{0,4}\)"
)
_CONCAT = re.compile(r"""(['"])([^'"\n]{0,4096})\1\s{0,8}[+&]\s{0,8}(['"])([^'"\n]{0,4096})\3""")
_MAX_PASSES = 64


def _chr(code: str) -> str:
    n = int(code)
    return chr(n) if 0 < n < 0x110000 else ""


def _quote(value: str) -> str:
    return "'" + value.replace("'", "") + "'"


def normalize_script(text: str) -> str:
    """Return the normalised form of ``text`` (see module docstring)."""
    out = _BACKTICK.sub("", text[:_MAX_NORM])
    out = _CARET.sub("", out)
    out = _PS_CHAR.sub(lambda m: _quote(_chr(m.group(1) or m.group(2))), out)
    out = _VB_CHR.sub(lambda m: '"' + _chr(m.group(1)).replace('"', "") + '"', out)
    out = _JS_FCC.sub(
        lambda m: _quote("".join(_chr(c.strip()) for c in m.group(1).split(","))), out
    )
    for _ in range(_MAX_PASSES):
        folded = _CONCAT.sub(lambda m: m.group(1) + m.group(2) + m.group(4) + m.group(1), out)
        if folded == out:
            break
        out = folded
    return out


def analyze_script(inp: AnalyzerInput) -> ScriptModel:
    """Produce the :class:`ScriptModel` for script and virtual-script artifacts."""
    with parse_guard("script"):
        text, _enc, _trunc = decode_full_text(inp.data)
        inp.budget.check()
        _lang, conf, _scores = score_script(text, inp.artifact.type_info.claimed_extension)
        if inp.artifact.real_type in GROUPS["script_virtual"]:
            conf = "high"
        return ScriptModel(
            language=inp.artifact.real_type,
            raw_text=text,
            normalized_text=normalize_script(text),
            line_count=text.count("\n") + (1 if text and not text.endswith("\n") else 0),
            language_confidence=conf,
        )


# ``text`` too: short scripts that score below the language threshold still get
# the language-independent SCR subset (SCR-002/003/004/005/008, ANL-03).
register(
    "script",
    AnalyzerSpec(
        key=SCRIPT, applies_to=GROUPS["script_group"] | {FileType.TEXT}, fn=analyze_script
    ),
)
