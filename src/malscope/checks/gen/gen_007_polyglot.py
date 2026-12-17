r"""GEN-007: Polyglot or embedded format at offset > 0 (catalog 8.1, PRD FR-09).

What: the whole artifact is scanned for validated signatures - ``MZ`` (+ valid
``e_lfanew`` and ``PE\0\0``), ``\x7fELF`` (valid ``e_ident``), Mach-O,
``PK\x03\x04`` (version <= 63, name 1..1024), ``%PDF-1.``, OLE2, RAR, 7z,
``MSCF``, ``{\rtf`` and ``<hta:application``. Offset 0 and regions that are
normal container parts are excluded: extracted children, PE resources, ZIP
entries (ZIP-like containers ignore their own ``PK`` headers), PDF streams,
and OLE containers' own OLE signature. ``TypeInfo.secondary_types`` from type
detection is merged in.

Why: polyglots evade gateway parsers that only look at the primary type (CL 3.3).

Severity: medium; high when the embedded format is PE, ELF, Mach-O, OLE, HTA or
a ZIP whose first entry has an ``EXEC_EXT`` name - unless the artifact carries
an installer/SFX signature (``ctx.features.installer``, GEN-015).

FP: medium - SFX installers, documents with embedded fonts/images. OLE
containers are not scanned for foreign signatures because stream boundaries are
not visible here (OFF/GEN-009 cover embedded objects).
"""

from __future__ import annotations

from typing import Final

from malscope.checks.gen._base import ev, finish
from malscope.checks.gen._embedded import (
    embedded_value,
    excluded_ranges,
    in_ranges,
    kind_of_type,
    scan_signatures,
)
from malscope.checks.gen._magic import EXEC_EXT, zip_entry_name_at
from malscope.checks.gen._names import last_ext
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import EvidenceForm, LocationKind, ScoreCategory, Severity
from malscope.core.filetypes import FileType

_HIGH_KINDS: Final = frozenset({"pe", "elf", "macho", "ole", "hta"})
_OLE_LIKE: Final = frozenset({FileType.OLE_OFFICE, FileType.MSI})


@check(
    id="GEN-007",
    title="Polyglot file or embedded format at a non-zero offset",
    description=(
        "A second valid file format starts inside the artifact outside of any normal "
        "container part; polyglot files evade parsers that only inspect the primary type "
        "(CL 3.3, PRD FR-09)."
    ),
    recommendation=(
        "Review the embedded format at the reported offset; carve and analyse it as a "
        "separate artifact."
    ),
    applies_to=("*",),
    default_severity=Severity.MEDIUM,
    score_category=ScoreCategory.STRUCTURE,
    attack=("T1027.009",),
    checklist_ref="3.3",
)
def gen_polyglot(ctx: CheckContext) -> CheckOutcome:
    """Collect validated embedded signatures and secondary types at offset > 0."""
    hits: dict[int, str] = {}
    if ctx.real_type not in _OLE_LIKE:
        hits.update({off: kind for kind, off in scan_signatures(ctx)})
    member_ranges = excluded_ranges(ctx)
    for sec in ctx.artifact.type_info.secondary_types:
        # Secondary types inside extracted members are normal container parts.
        if sec.offset > 0 and not in_ranges(sec.offset, member_ranges):
            hits.setdefault(sec.offset, kind_of_type(sec.type))
    installer = ctx.features.installer
    evidence = []
    escalate = False
    for off in sorted(hits):
        kind = hits[off]
        dangerous = kind in _HIGH_KINDS
        if kind == "zip":
            name = zip_entry_name_at(ctx.data, off)
            dangerous = name is not None and (last_ext(name) or "") in EXEC_EXT
        raises = dangerous and installer is None
        escalate |= raises
        evidence.append(
            ev(
                EvidenceForm.BYTES,
                embedded_value(kind, off),
                offset=off,
                loc=LocationKind.OFFSET,
                raises=raises,
            )
        )
    detail = "An installer/SFX signature is present; escalation suppressed." if installer else None
    return finish(
        evidence,
        severity=Severity.HIGH if escalate else None,
        reason="embedded executable-capable format" if escalate else None,
        detail=detail if evidence else None,
    )
