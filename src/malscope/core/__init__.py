"""Core contracts shared by all work packages (owned by WP-1, frozen after M1).

Public API re-exported for check authors::

    from malscope.core import check, CheckContext, CheckOutcome, Evidence, FindingDraft
"""

from __future__ import annotations

from malscope.core.check import CheckOutcome, CheckSpec, check
from malscope.core.context import CheckContext, CorrelationContext, ProvisionalFinding
from malscope.core.enums import (
    CheckScope,
    CheckStatus,
    EvidenceForm,
    EvidenceKind,
    FindingConfidence,
    LocationKind,
    ScoreCategory,
    Severity,
    SkipReason,
)
from malscope.core.filetypes import FileType
from malscope.core.models import Evidence, FindingDraft, Location

__all__ = [
    "CheckContext",
    "CheckOutcome",
    "CheckScope",
    "CheckSpec",
    "CheckStatus",
    "CorrelationContext",
    "Evidence",
    "EvidenceForm",
    "EvidenceKind",
    "FileType",
    "FindingConfidence",
    "FindingDraft",
    "Location",
    "LocationKind",
    "ProvisionalFinding",
    "ScoreCategory",
    "Severity",
    "SkipReason",
    "check",
]
