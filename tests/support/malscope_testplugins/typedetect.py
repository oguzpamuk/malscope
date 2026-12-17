"""Stub type detector."""

from __future__ import annotations

from malscope.core.context import ByteView
from malscope.core.enums import FindingConfidence
from malscope.core.filetypes import FileType
from malscope.core.models import TypeInfo
from malscope.pipeline.walker import claimed_extension
from malscope.safety.limits import Budget


def detect(
    data: ByteView, display_name: str, type_hint: FileType | None, budget: Budget
) -> TypeInfo:
    """Magic-based stub detection."""
    budget.check()
    head = data.head(8)
    if type_hint is not None:
        real = type_hint
    elif head.startswith(b"CONT"):
        real = FileType.ZIP
    elif head.startswith(b"MZ"):
        real = FileType.PE_EXE
    elif head.startswith(b"%PDF"):
        real = FileType.PDF
    else:
        real = FileType.TEXT
    return TypeInfo(
        real_type=real,
        confidence=FindingConfidence.HIGH,
        claimed_extension=claimed_extension(display_name),
        reasons=("stub",),
    )
