"""CAT 6.2 script language scoring (bounded regexes on the first 64 KB of text).

Each indicator scores +1 (max 6 per language); "definitive" indicators decide
alone with high confidence. A claimed script extension adds +2 to its language
when that language has at least one indicator (ANL-03). Score < 3 -> plain
``text``; ties are broken by the claimed extension. Confidence: >= 5 high, 3-4 medium.
"""

from __future__ import annotations

import re
from typing import Final

from malscope.core.filetypes import FileType

__all__ = ["DEFINITIVE", "INDICATORS", "score_script"]

_M = re.MULTILINE | re.IGNORECASE
_F = FileType

INDICATORS: Final[dict[FileType, tuple[re.Pattern[str], ...]]] = {
    _F.PS1: tuple(
        re.compile(p, _M)
        for p in (
            r"\$[A-Za-z_]\w{0,64}\s{0,8}=",
            r"\b(?:Invoke|Get|Set|New|Start|Add)-[A-Z]\w{1,64}",
            r"-join\b",
            r"\[[A-Za-z.]{1,128}\]::",
            r"\bparam\s{0,8}\(",
            r"\|\s{0,8}Out-Null",
        )
    ),
    _F.VBS: tuple(
        re.compile(p, _M)
        for p in (
            r"^\s{0,32}Dim\s",
            r"CreateObject\(",
            r"WScript\.",
            r"End (?:Sub|Function)",
            r"On Error Resume Next",
            r"^\s{0,32}Set\s+\w{1,64}\s{0,8}=",
        )
    ),
    _F.JS: tuple(
        re.compile(p, _M)
        for p in (
            r"\b(?:var|let|const)\s",
            r"function\s{0,8}\w{0,64}\s{0,8}\(",
            r"ActiveXObject",
            r"WScript\.",
            r"=>",
            r"\.prototype\.",
        )
    ),
    _F.BAT: tuple(
        re.compile(p, _M)
        for p in (
            r"^@?echo off",
            r"%~[dpnxf0-9]",
            r"^\s{0,32}set\s+/?\w{0,8}\s{0,8}\w{1,64}=",
            r"\bgoto\s+:?\w",
            r"%[A-Za-z_]{1,64}%",
            r"^\s{0,32}::",
        )
    ),
    _F.SH: tuple(re.compile(p, _M) for p in (r"\bfi\b", r"\besac\b", r"\$\(", r"^\s{0,32}then\b")),
    _F.PY: tuple(
        re.compile(p, _M)
        for p in (
            r"^import\s",
            r"^from\s+[\w.]{1,128}\s+import",
            r"def\s+\w{1,64}\(.{0,256}\):",
            r"if __name__ ==",
        )
    ),
}

#: Definitive markers -> (type, needs to be at file start).
DEFINITIVE: Final[tuple[tuple[re.Pattern[str], FileType], ...]] = (
    (re.compile(r"<hta:application", re.IGNORECASE), _F.HTA),
    (re.compile(r"<\?php", re.IGNORECASE), _F.PHP),
    (re.compile(r"<scriptlet\b|<registration\b", re.IGNORECASE), _F.SCT),
    (re.compile(r"^\s{0,64}<(?:package|job)\b", re.IGNORECASE), _F.WSF),
    (re.compile(r"\A#!\s{0,4}(?:/usr)?/bin/(?:env\s+)?(?:ba|z|da)?sh\b"), _F.SH),
    (re.compile(r"\A#!\s{0,4}\S{0,64}python"), _F.PY),
    (re.compile(r"#@~\^[A-Za-z0-9+/]{6}=="), _F.VBE),
)

#: Bonus for the language named by the claimed extension (ANL-03, catalog 6.2).
EXT_HINT_BONUS: Final = 2

_EXT_LANG: Final[dict[str, FileType]] = {
    ".ps1": _F.PS1,
    ".psm1": _F.PS1,
    ".vbs": _F.VBS,
    ".js": _F.JS,
    ".bat": _F.BAT,
    ".cmd": _F.BAT,
    ".sh": _F.SH,
    ".py": _F.PY,
    ".jse": _F.JSE,
    ".vbe": _F.VBE,
}


def score_script(text: str, claimed_ext: str | None) -> tuple[FileType | None, str, dict[str, int]]:
    """Return ``(language or None, confidence, scores)`` for the first 64 KB of ``text``."""
    window = text[:65536]
    for pattern, lang in DEFINITIVE:
        if pattern.search(window):
            if lang is _F.VBE and claimed_ext == ".jse":
                lang = _F.JSE
            return lang, "high", {lang.value: 6}
    scores = {
        lang: min(6, sum(1 for p in pats if p.search(window))) for lang, pats in INDICATORS.items()
    }
    hint = _EXT_LANG.get(claimed_ext or "")
    if hint is not None and scores.get(hint, 0) >= 1:
        # ANL-03: a declared script extension backed by at least one indicator of
        # that language is +2 (short PowerShell cradles have only 1-2 indicators).
        scores[hint] = min(6, scores[hint] + EXT_HINT_BONUS)
    best = max(scores.values())
    named = {k.value: v for k, v in scores.items() if v}
    if best < 3:
        return None, "low", named
    tied = [lang for lang, s in scores.items() if s == best]
    lang = hint if hint in tied else tied[0]
    return lang, "high" if best >= 5 else "medium", named
