"""Typed keys for parsed models (``ctx.model(PE)`` returns a :class:`PeModel`).

Each key names the analyzer that produces the model and the optional packages
that analyzer needs. A check lists the keys it uses in ``CheckSpec.models``;
the engine resolves them *before* calling ``run`` and maps failures to
``skipped:parse_failed`` / ``skipped:missing_dependency`` (FR-22, ADR-10).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Generic, TypeVar

from malscope.core import parsed

__all__ = [
    "ALL_MODEL_KEYS",
    "ARCHIVE",
    "DOTNET",
    "ELF",
    "HTML",
    "LNK",
    "OLE",
    "OOXML",
    "PDF",
    "PE",
    "RTF",
    "SCRIPT",
    "TEXT",
    "ModelKey",
]

T = TypeVar("T")


@dataclass(frozen=True, slots=True)
class ModelKey(Generic[T]):
    """Identifies a parsed model and its static type.

    Attributes:
        name: Analyzer name (registry key).
        type: Model class, used for typing and runtime ``isinstance`` checks.
    """

    name: str
    type: type[T]


TEXT: ModelKey[parsed.TextView] = ModelKey("text", parsed.TextView)
SCRIPT: ModelKey[parsed.ScriptModel] = ModelKey("script", parsed.ScriptModel)
PE: ModelKey[parsed.PeModel] = ModelKey("pe", parsed.PeModel)
DOTNET: ModelKey[parsed.DotnetModel] = ModelKey("dotnet", parsed.DotnetModel)
ELF: ModelKey[parsed.ElfModel] = ModelKey("elf", parsed.ElfModel)
OLE: ModelKey[parsed.OleModel] = ModelKey("ole", parsed.OleModel)
OOXML: ModelKey[parsed.OoxmlModel] = ModelKey("ooxml", parsed.OoxmlModel)
RTF: ModelKey[parsed.RtfModel] = ModelKey("rtf", parsed.RtfModel)
PDF: ModelKey[parsed.PdfModel] = ModelKey("pdf", parsed.PdfModel)
LNK: ModelKey[parsed.LnkModel] = ModelKey("lnk", parsed.LnkModel)
ARCHIVE: ModelKey[parsed.ArchiveListing] = ModelKey("archive", parsed.ArchiveListing)
HTML: ModelKey[parsed.HtmlModel] = ModelKey("html", parsed.HtmlModel)

ALL_MODEL_KEYS: tuple[ModelKey[object], ...] = (
    TEXT,
    SCRIPT,
    PE,
    DOTNET,
    ELF,
    OLE,
    OOXML,
    RTF,
    PDF,
    LNK,
    ARCHIVE,
    HTML,
)  # type: ignore[assignment]
