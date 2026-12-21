"""Versioned prompt texts (AIS §6), loaded with ``importlib.resources``.

Prompts are never formatted with sample text.

The system prompt contains no variables (cacheable). The user template uses
``string.Template`` placeholders; substituted values are inserted literally,
so braces or ``$`` inside the summary JSON cannot alter the template.
"""

from __future__ import annotations

import secrets
from collections.abc import Callable
from functools import cache
from importlib import resources
from string import Template
from typing import Final

__all__ = [
    "PROMPT_VERSION",
    "RETRY_NOTES",
    "load_system_prompt",
    "make_nonce",
    "render_user_message",
]

PROMPT_VERSION: Final = "malscope-score-v1.1.0"
#: Every shipped version stays loadable (``[ai] prompt_version``) so earlier
#: reports can be reproduced.
_FILES: Final = {
    "malscope-score-v1.0.0": ("system_v1_0_0.txt", "user_v1_0_0.txt"),
    "malscope-score-v1.1.0": ("system_v1_1_0.txt", "user_v1_1_0.txt"),
}

#: Fixed FR-33 retry notes; they never contain model or sample text (AIS §6.2).
RETRY_NOTES: Final[dict[str, str]] = {
    "schema_invalid": "the response must be one JSON object matching the response schema exactly",
    "out_of_range": "score must be an integer 0-100",
    "unknown_finding_id": (
        "every key_findings id must equal the id of an object in the findings array; "
        "ids seen only inside evidence are not valid"
    ),
    "timeout": "the previous request timed out; answer concisely",
    "max_tokens": "the previous answer was cut off; keep the rationale short",
}


def _read(name: str) -> str:
    return resources.files(__package__).joinpath(name).read_text("utf-8")


@cache
def load_system_prompt(version: str = PROMPT_VERSION) -> str:
    """Return the full, fixed system prompt text for ``version``."""
    try:
        system_file, _ = _FILES[version]
    except KeyError as exc:
        raise ValueError(f"unknown prompt version {version!r}") from exc
    return _read(system_file).rstrip("\n") + "\n"


@cache
def _user_template(version: str) -> Template:
    try:
        _, user_file = _FILES[version]
    except KeyError as exc:
        raise ValueError(f"unknown prompt version {version!r}") from exc
    return Template(_read(user_file).rstrip("\n"))


def make_nonce(summary_json: str, token: Callable[[], str] | None = None) -> str:
    """Return a random 12-hex-char block id that does not occur in ``summary_json``."""
    gen = token or (lambda: secrets.token_hex(6))
    for _ in range(32):
        nonce = gen()
        if nonce not in summary_json:
            return nonce
    raise RuntimeError("could not generate a unique nonce")


def render_user_message(
    summary_json: str,
    nonce: str,
    *,
    version: str = PROMPT_VERSION,
    retry_reason: str | None = None,
) -> str:
    """Build the user message; ``retry_reason`` selects a fixed FR-33 note."""
    text = _user_template(version).substitute(
        prompt_version=version, nonce=nonce, summary_json=summary_json
    )
    if retry_reason is not None:
        note = RETRY_NOTES.get(retry_reason, RETRY_NOTES["schema_invalid"])
        text += (
            "\n\nYour previous answer was rejected by the validator: "
            f"{note}. Return a corrected JSON object."
        )
    return text
