"""Reporter plugin interface (NFR-11) - implemented by WP-5.

Reporters receive the immutable :class:`~malscope.core.models.Report` and must
sanitise every sample- or LLM-derived string at render time through
``safety.text`` (SEC-50..56).
"""

from __future__ import annotations

from typing import Protocol

from malscope.core.models import Report
from malscope.core.registry import NamedRegistry

__all__ = ["REPORTERS", "Reporter"]


class Reporter(Protocol):
    """Renders a report to text (the CLI writes it atomically with 0600 perms)."""

    name: str
    extension: str

    def render(self, report: Report) -> str:
        """Return the rendered document."""
        ...


REPORTERS: NamedRegistry[Reporter] = NamedRegistry("reporter")
