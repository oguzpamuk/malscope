"""Shared artifact features (catalog section 2, shared features).

Features are computed for every artifact before its checks run, even when the
related checks are disabled, so check order never changes results (FR-21).
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Final

from malscope.core.context import ArtifactFeatures, ByteView, ModelProvider
from malscope.core.errors import ModelUnavailable
from malscope.core.filetypes import GROUPS, TYPE_PACK_FAMILIES, FileType
from malscope.core.modelkeys import PE
from malscope.core.models import Artifact, ChildSummary, LimitEvent

__all__ = ["INSTALLER_SIGNATURES", "compute_features", "detect_installer"]

#: GEN-015 installer / SFX / wrapper byte signatures (catalog 8.1).
INSTALLER_SIGNATURES: Final[tuple[tuple[str, bytes], ...]] = (
    ("nsis", b"\xef\xbe\xad\xdeNullsoftInst"),
    ("inno", b"Inno Setup Setup Data"),
    ("inno", b"rDlPtS"),
    ("7z_sfx", b";!@Install@!UTF-8!"),
    ("winrar_sfx", b"WinRAR SFX"),
    ("installshield", b"InstallShield"),
    ("wix_burn", b".wixburn"),
    ("pyinstaller", b"MEI\x0c\x0b\x0a\x0b\x0e"),
    ("py2exe", b"PYTHONSCRIPT"),
    ("autoit", b"AU3!EA06"),
    ("autoit", b"AU3!EA05"),
    ("electron", b"app.asar"),
    ("node_sea", b"NODE_SEA_BLOB"),
)
#: Installer signatures are searched in the first and last 16 MiB only.
_SCAN_SPAN: Final = 16 * 1024 * 1024
_CONTAINERS: Final = GROUPS["archive"] | GROUPS["diskimage"]


def detect_installer(artifact: Artifact, data: ByteView) -> str | None:
    """Return the installer/wrapper name for PE artifacts (bounded byte search)."""
    if artifact.real_type not in GROUPS["pe_group"]:
        return None
    head = data.head(_SCAN_SPAN)
    tail = data.tail(_SCAN_SPAN) if data.size > _SCAN_SPAN else b""
    for name, signature in INSTALLER_SIGNATURES:
        if signature in head or signature in tail:
            return name
    return None


def _signed(artifact: Artifact, models: ModelProvider) -> bool:
    if artifact.real_type not in GROUPS["pe_group"]:
        return False
    try:
        return models.get(PE).is_signed
    except ModelUnavailable:
        return False


def compute_features(
    *,
    artifact: Artifact,
    data: ByteView,
    models: ModelProvider,
    children: Iterable[ChildSummary],
    ancestor_types: tuple[FileType, ...],
    parse_errors: Mapping[str, str],
    limit_events: Iterable[LimitEvent],
    type_pack_families: frozenset[str],
) -> ArtifactFeatures:
    """Compute :class:`ArtifactFeatures` for one artifact.

    Args:
        artifact: The artifact.
        data: Its bytes.
        models: Model provider (``PE`` is used for ``signed`` when available).
        children: Direct children found by the Extract stage.
        ancestor_types: Ancestor real types, nearest first.
        parse_errors: Analyzer/extractor failures (GEN-012).
        limit_events: Limits enforced on this artifact (GEN-022).
        type_pack_families: Families with at least one type-specific MVP check.
    """
    decoded = tuple(c.real_type for c in children if c.extraction.is_decoded)
    family = TYPE_PACK_FAMILIES.get(artifact.real_type)
    return ArtifactFeatures(
        installer=detect_installer(artifact, data),
        signed=_signed(artifact, models),
        decoded_children_types=decoded,
        ancestor_types=ancestor_types,
        container_depth=sum(1 for t in ancestor_types if t in _CONTAINERS),
        parse_errors=dict(sorted(parse_errors.items())),
        limit_events=tuple(limit_events),
        type_pack_available=family is not None and family in type_pack_families,
    )
