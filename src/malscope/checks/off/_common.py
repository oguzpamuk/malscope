"""OFF family helpers: office model selection and VBA source access.

VBA checks run on ``vba_source`` artifacts (one module each). At document
level they return ``passed`` when VBA children exist (findings live on the
children, catalog 8.7 note); only when the pipeline produced no ``vba_source``
child (limits) the modules carried by the OLE/OOXML model are scanned.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping
from dataclasses import dataclass

from malscope.checks.scr import _common as cm
from malscope.core.context import CheckContext
from malscope.core.enums import EvidenceKind, LocationKind, SkipReason
from malscope.core.errors import SkipCheck
from malscope.core.filetypes import FileType
from malscope.core.modelkeys import OLE, OOXML, RTF, TEXT
from malscope.core.models import Evidence, Location
from malscope.core.parsed import OleModel, OoxmlModel, OoxmlRelationship, RtfModel


@dataclass(frozen=True, slots=True)
class VbaSource:
    """One VBA module's code and where it came from."""

    module: str
    code: str


def is_encrypted_ole(model: OleModel) -> bool:
    """True if the OLE document's content is encrypted and was not decrypted (OFF-016)."""
    if model.decrypted_with:
        return False
    names = {s.path.rsplit("/", 1)[-1].lower() for s in model.streams}
    return model.is_encrypted or {"encryptioninfo", "encryptedpackage"} <= names


def office_model(ctx: CheckContext, *, allow_encrypted: bool = False) -> OleModel | OoxmlModel:
    """Return the OLE or OOXML model for an office artifact (``SkipCheck`` if unavailable).

    Raises:
        SkipCheck: ``encrypted`` when the content is encrypted and could not be
            decrypted: dependent checks must not report ``passed`` on content
            they never saw (catalog OFF-016, ANL-10). OFF-016 itself passes
            ``allow_encrypted=True``.
    """
    if ctx.real_type is FileType.OOXML:
        return cm.require(ctx, OOXML)
    model = cm.require(ctx, OLE)
    if not allow_encrypted and is_encrypted_ole(model):
        raise SkipCheck(SkipReason.ENCRYPTED, "encrypted document")
    return model


def rtf_model(ctx: CheckContext) -> RtfModel:
    """Return the RTF model (``SkipCheck`` if unavailable)."""
    return cm.require(ctx, RTF)


def has_vba_project_child(ctx: CheckContext) -> bool:
    """True when VBA findings will be reported on a descendant artifact instead.

    Two layouts exist: an OLE document whose modules were extracted as direct
    ``vba_source`` children, and an OOXML document whose ``vbaProject.bin`` was
    extracted as an OLE child (the modules then sit one level deeper). In both
    cases the descendant owns the VBA findings, so the container must not
    report them again (catalog 8.7: one finding per observation).
    """
    for child in ctx.children:
        if child.real_type is FileType.VBA_SOURCE:
            return True
        if (
            ctx.real_type is FileType.OOXML
            and child.real_type is FileType.OLE_OFFICE
            and child.name_display.lower().endswith("vbaproject.bin")
        ):
            return True
    return False


def vba_sources(ctx: CheckContext) -> list[VbaSource]:
    """VBA code visible at this artifact (see module docstring)."""
    if ctx.real_type is FileType.VBA_SOURCE:
        return [VbaSource(ctx.display_name, cm.require(ctx, TEXT).text)]
    if has_vba_project_child(ctx):
        return []
    model = office_model(ctx)
    return [VbaSource(m.name, m.code) for m in model.vba_modules]


def vba_find(
    ctx: CheckContext, patterns: Mapping[str, re.Pattern[str]]
) -> list[tuple[VbaSource, cm.Match]]:
    """Run patterns over every visible VBA module."""
    out: list[tuple[VbaSource, cm.Match]] = []
    for src in vba_sources(ctx):
        for m in cm.dedupe(cm.find_all(ctx, patterns, src.code)):
            out.append((src, m))
    return out


def vba_evidence(src: VbaSource, m: cm.Match, *, raises: bool = False) -> Evidence:
    """Pattern evidence located in a VBA module (module name + line)."""
    from malscope.core.enums import EvidenceForm

    loc = Location(
        kind=LocationKind.VBA_MODULE,
        path=src.module,
        offset=m.offset,
        line=cm.line_number(src.code, m.offset) if m.offset is not None else None,
    )
    return Evidence(
        form=EvidenceForm.PATTERN,
        value=m.value,
        kind=EvidenceKind.STATIC_CODE,  # decompressed VBA source (ANL-15)
        location=loc,
        pattern_id=m.pattern_id,
        offsets=() if m.offset is None else (m.offset,),
        raises_severity=raises,
    )


def rel_evidence(rel: OoxmlRelationship, *, raises: bool = False) -> Evidence:
    """Identical evidence value for OFF-009/010/011 so suppression can match (catalog 5.3)."""
    short = rel.rel_type.rsplit("/", 1)[-1]
    return cm.field_evidence(
        "rels:Target",
        f"{rel.target} (Type={short}, Id={rel.rel_id})",
        location=Location(kind=LocationKind.OOXML_PART, path=rel.source_part),
        raises=raises,
    )


def rel_short_type(rel: OoxmlRelationship) -> str:
    """Last path component of the relationship type URI, lower-cased."""
    return rel.rel_type.rsplit("/", 1)[-1].lower()


def mask_user(value: str) -> str:
    """Mask a user name from document metadata: ``<user:hash8>``."""
    return "<user:" + hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()[:8] + ">"
