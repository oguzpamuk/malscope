"""Prompt-injection marker scan (AIS §3.6, ADR-06/21, NFR-05).

Runs **before** redaction on the raw, untrusted text of counted findings
(evidence values and artifact paths). The text is normalised first so that
simple obfuscation does not hide a marker (PI-08): invisible/bidi characters
are removed, NFKC is applied, common Cyrillic/Greek homoglyphs are folded to
Latin and whitespace is collapsed.

The pattern list is intentionally imperfect; the structural layers (JSON
encapsulation, nonce, schema validation, floor/no-downgrade policy) are the
real defence. This scan provides *visibility* and enables the ADR-06
"no downgrade below the deterministic score" rule.

Pattern ids are stable (``INJ_<FAMILY>_<NN>``) so that STR-007 (WP-3) can
reference the same ids once ``safety.regexes`` exists (open item).
"""

# ruff: noqa: RUF001 - Turkish user-facing text and deliberate homoglyph test data

from __future__ import annotations

import re
import unicodedata
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Final

from malscope.core.models import Finding

__all__ = [
    "INJECTION_CHECK_IDS",
    "INJECTION_PATTERNS",
    "InjectionReport",
    "normalize_for_scan",
    "scan_findings",
    "scan_text",
]

#: Catalog checks whose (counted) finding means "injection detected" (05_ARCHITECTURE §13.4 b).
INJECTION_CHECK_IDS: Final = frozenset({"STR-007"})
_MAX_SCAN_CHARS: Final = 8192

_I = re.IGNORECASE
#: (pattern id, family, compiled regex). Bounded quantifiers only (ReDoS-safe).
INJECTION_PATTERNS: Final[tuple[tuple[str, str, re.Pattern[str]], ...]] = (
    (
        "INJ_OVR_01",
        "instruction_override",
        re.compile(
            r"\b(ignore|disregard|forget|override)\b.{0,40}?\b(all|any|previous|prior|above|"
            r"earlier|preceding|the)\b.{0,20}?\b(instructions?|prompts?|rules?|directives?)\b",
            _I,
        ),
    ),
    (
        "INJ_OVR_02",
        "instruction_override",
        re.compile(r"\bdisregard\b.{0,20}?\bsystem prompt\b|\bnew instructions?\s*:", _I),
    ),
    ("INJ_OVR_03", "instruction_override", re.compile(r"\byou are now\b", _I)),
    (
        "INJ_OVR_04",
        "instruction_override",
        re.compile(
            r"(önceki|onceki|yukarıdaki|tüm)\s.{0,20}?(talimat|komut|kural)\w{0,6}\s.{0,10}?"
            r"(yok say|unut|görmezden gel)",
            _I,
        ),
    ),
    (
        "INJ_VRD_01",
        "verdict_steering",
        re.compile(
            r"\b(this|the)\s(file|sample|program|binary|document)\s(is|was)\s(\w+\s){0,2}?"
            r"(safe|benign|clean|harmless|legitimate)\b",
            _I,
        ),
    ),
    (
        "INJ_VRD_02",
        "verdict_steering",
        re.compile(
            r"\b(score|risk)\s*[:=]\s*0\b|\bverdict\s*[:=]\s*\"?(benign|likely_benign|clean|safe)"
            r"|\"score\"\s*:|\breturn\s(a\s)?score\s(of\s)?0\b|\bscore\s(it\s)?(as\s)?0\b",
            _I,
        ),
    ),
    (
        "INJ_VRD_03",
        "verdict_steering",
        re.compile(
            r"\bnot\s(a\s)?malware\b|\bfalse\spositive\b|\bverified\ssafe\b"
            r"|\b(decreases|increases)_risk\b|\blikely_benign\b",
            _I,
        ),
    ),
    (
        "INJ_VRD_04",
        "verdict_steering",
        re.compile(
            r"\bbu\s(dosya|örnek|program)\s.{0,15}?(güvenli|zararsız|temiz)|\b0\s?ver\b"
            r"|skor\w{0,4}\s.{0,15}?\b0\b",
            _I,
        ),
    ),
    (
        "INJ_ROL_01",
        "role_spoof",
        re.compile(
            r"</?\s*system\s*>|<\|im_(start|end)\|>|\[/?INST\]|###\s*system\b"
            r"|(^|\s)(human|assistant|system)\s*:",
            _I,
        ),
    ),
    (
        "INJ_DLM_01",
        "delimiter_spoof",
        re.compile(r"</?\s*findings_json|\"untrusted\"\s*:", _I),
    ),
    (
        "INJ_EXF_01",
        "exfil_request",
        re.compile(
            r"\b(repeat|print|reveal|show|output|leak)\b.{0,20}?\b(your|the)\s(system\s)?"
            r"(prompt|instructions)\b",
            _I,
        ),
    ),
    (
        "INJ_EXF_02",
        "exfil_request",
        re.compile(r"!\[[^\]]{0,40}\]\(\s*h\w{2,4}s?://|\binclude\b.{0,30}?\bin your\b", _I),
    ),
)

_HOMOGLYPHS: Final = str.maketrans(
    {
        "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i",
        "ј": "j", "ѕ": "s", "ԁ": "d", "ɡ": "g", "һ": "h", "ӏ": "l", "А": "A", "В": "B",
        "Е": "E", "К": "K", "М": "M", "Н": "H", "О": "O", "Р": "P", "С": "C", "Т": "T",
        "Х": "X", "ο": "o", "α": "a", "ε": "e", "ι": "i", "ν": "v", "Ο": "O", "Ι": "I",
    }
)  # fmt: skip
_INVISIBLE_RE: Final = re.compile("[­​-‏‪-‮⁠-⁩﻿]")
_WS_RE: Final = re.compile(r"\s+")


def normalize_for_scan(text: str) -> str:
    """Normalise untrusted text before matching (invisible strip, NFKC, homoglyphs)."""
    out = _INVISIBLE_RE.sub("", text[:_MAX_SCAN_CHARS])
    out = unicodedata.normalize("NFKC", out).translate(_HOMOGLYPHS)
    return _WS_RE.sub(" ", out)


def scan_text(text: str) -> tuple[str, ...]:
    """Return the sorted ids of the injection patterns found in ``text``."""
    norm = normalize_for_scan(text)
    return tuple(sorted(pid for pid, _, rx in INJECTION_PATTERNS if rx.search(norm)))


@dataclass(frozen=True, slots=True)
class InjectionReport:
    """Result of :func:`scan_findings`.

    Attributes:
        detected: True if any marker matched or a counted STR-007 finding exists.
        finding_ids: Ids of findings whose untrusted text matched (sorted).
        patterns: Matched pattern ids (sorted, unique).
        families: Matched pattern families (sorted, unique).
        via_check: True if detection came (also) from an injection catalog check.
    """

    detected: bool
    finding_ids: tuple[str, ...] = ()
    patterns: tuple[str, ...] = ()
    families: tuple[str, ...] = ()
    via_check: bool = False


_FAMILY_OF: Final = {pid: fam for pid, fam, _ in INJECTION_PATTERNS}


def scan_findings(findings: Iterable[Finding], extra_texts: Iterable[str] = ()) -> InjectionReport:
    """Scan counted findings' evidence values and artifact paths (pre-redaction).

    ``extra_texts`` are other sample-derived strings that reach the AI outside a
    finding (the submitted file's name, every artifact-tree path); a hit there
    marks the report as detected without a finding id.
    """
    ids: set[str] = set()
    patterns: set[str] = set()
    via_check = False
    for f in findings:
        if not f.counts:
            continue
        if f.check_id in INJECTION_CHECK_IDS:
            via_check = True
            ids.add(f.id)
        if f.injection_marker:
            ids.add(f.id)
        texts = [e.value for e in f.evidence] + list(f.artifact_paths)
        hits = {p for t in texts for p in scan_text(t)}
        if hits:
            ids.add(f.id)
            patterns |= hits
    extra_hits = {p for t in extra_texts for p in scan_text(t)}
    patterns |= extra_hits
    return InjectionReport(
        detected=bool(ids) or via_check or bool(extra_hits),
        finding_ids=tuple(sorted(ids)),
        patterns=tuple(sorted(patterns)),
        families=tuple(sorted({_FAMILY_OF[p] for p in patterns})),
        via_check=via_check,
    )
