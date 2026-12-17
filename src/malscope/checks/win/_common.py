"""WIN family helpers: INI section/key lookup on the TEXT view."""

from __future__ import annotations

import re
from itertools import pairwise

from malscope.checks.win import _patterns as pt


def section_values(text: str, section: str, key: re.Pattern[str]) -> list[tuple[int, str]]:
    """Return ``(offset, value)`` of ``key`` lines inside ``[section]`` (case-insensitive)."""
    out: list[tuple[int, str]] = []
    heads = [(m.start(), m.group("s").strip().lower()) for m in pt.SECTION.finditer(text)]
    heads.append((len(text), ""))
    for (start, name), (end, _) in pairwise(heads):
        if name != section.lower():
            continue
        for m in key.finditer(text, start, end):
            out.append((m.start("v"), m.group("v").strip().strip('"')))
    return out
