"""Harmless, deterministic fixture builders (stdlib only) - see docs/dev/fixture-builders.md.

Import from tests as ``from tests.fixtures.builders import pe, ole`` (run pytest
from the project root with ``python -m pytest``).
"""

from __future__ import annotations

from . import elf, iso, lnk, ole, ooxml, pdf, pe, rtf, text, zip

__all__ = ["elf", "iso", "lnk", "ole", "ooxml", "pdf", "pe", "rtf", "text", "zip"]
