"""HTM family helpers."""

from __future__ import annotations

import hashlib

from malscope.checks.scr import _common as cm
from malscope.core.context import CheckContext
from malscope.core.enums import LocationKind


def page_text(ctx: CheckContext) -> str:
    """Bounded TEXT view of the page / script (declared or converted to SkipCheck)."""
    return cm.bounded(cm.text_of(ctx))


def mask_email(email: str) -> str:
    """Mask an e-mail address (NFR-04): ``<email:hmac8@domain[.]tld>``.

    The local part is replaced by the first 8 hex chars of its SHA-256 (keyless;
    enough to correlate within one report without exposing the address).
    """
    local, _, domain = email.partition("@")
    digest = hashlib.sha256(local.lower().encode("utf-8", "replace")).hexdigest()[:8]
    return f"<email:{digest}@{domain.lower().replace('.', '[.]')}>"


LOC = LocationKind.HTML_ELEMENT
