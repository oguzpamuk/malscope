"""LNK family helpers: resolving the shortcut target from the parsed LnkModel."""

from __future__ import annotations

import re

from malscope.checks.lnk import _patterns as pt
from malscope.checks.scr import _common as cm
from malscope.core.enums import LocationKind
from malscope.core.models import Evidence, Location
from malscope.core.parsed import LnkModel


def expand_env(value: str) -> str:
    """Expand the well-known environment variables used by LNK targets (pure string op)."""

    def repl(m: re.Match[str]) -> str:
        token = m.group(0)
        return pt.ENV_VARS.get(token.lower(), token)

    return pt.ENV_REF.sub(repl, value)


def targets(lnk: LnkModel) -> list[tuple[str, str]]:
    """Return ``(field, value)`` candidates for the shortcut target, most specific first."""
    out: list[tuple[str, str]] = []
    for name, value in (
        ("LNK.TARGET_PATH", lnk.target_path),
        ("LNK.ENV_TARGET", lnk.env_target),
        ("LNK.RELATIVE_PATH", lnk.relative_path),
    ):
        if value:
            out.append((name, expand_env(value)))
    return out


def lolbin_target(lnk: LnkModel) -> tuple[str, str, str] | None:
    """Return ``(field, value, program)`` if any target candidate is a LOLBin."""
    for name, value in targets(lnk):
        prog = cm.is_lolbin_path(value)
        if prog:
            return name, value, prog
    return None


def lnk_field(name: str, value: str, *, raises: bool = False) -> Evidence:
    """Structural evidence for one LNK field."""
    return cm.field_evidence(
        name, value, location=Location(kind=LocationKind.LNK_FIELD, path=name), raises=raises
    )
