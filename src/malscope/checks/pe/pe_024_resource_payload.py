r"""PE-024: Embedded PE, archive or encrypted blob in a resource (catalog 8.3).

What: every resource leaf (type/name/language) is inspected through fixed
offset reads: (a) the content starts with ``MZ`` (validated PE), ``PK\x03\x04``,
7z, ``Rar!``, OLE2 or ``\x7fELF``; (b) size >= 32 KB, entropy >= 7.5, type
``RT_RCDATA`` / ``RT_HTML`` / custom (non-numeric or > 24) and no known
image/audio magic. Evidence: ``type/name/lang``, size, entropy, magic; the
extractor carves (a) as a child.

Why: droppers carry their payload in resources (CL 4.1).

Severity: medium; high when the content is PE/ELF or an archive whose first
entry is executable - unless an installer signature is present
(``ctx.features.installer``).

FP: medium (installers, tools shipping PEs in resources).

Suppresses: GEN-009 (same resource offset), GEN-011 (same region).
"""

from __future__ import annotations

from typing import Final

from malscope.checks.gen._base import ev, finish, hex_head
from malscope.checks.gen._embedded import embedded_value
from malscope.checks.gen._magic import EXEC_EXT, sniff, zip_entry_name_at
from malscope.checks.gen._names import last_ext
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import EvidenceForm, LocationKind, ScoreCategory, Severity
from malscope.core.modelkeys import PE
from malscope.core.models import Evidence

_PAYLOAD_KINDS: Final = frozenset({"pe", "elf", "zip", "7z", "rar", "ole"})
_STANDARD: Final = frozenset(
    {
        "RT_CURSOR",
        "RT_BITMAP",
        "RT_ICON",
        "RT_MENU",
        "RT_DIALOG",
        "RT_STRING",
        "RT_FONTDIR",
        "RT_FONT",
        "RT_ACCELERATOR",
        "RT_MESSAGETABLE",
        "RT_GROUP_CURSOR",
        "RT_GROUP_ICON",
        "RT_VERSION",
        "RT_DLGINCLUDE",
        "RT_PLUGPLAY",
        "RT_VXD",
        "RT_ANICURSOR",
        "RT_ANIICON",
        "RT_MANIFEST",
    }
)
_BLOB_TYPES: Final = frozenset({"RT_RCDATA", "RCDATA", "10", "RT_HTML", "HTML", "23"})


def custom_type(type_name: str) -> bool:
    """True for non-standard resource types (string names or ids > 24)."""
    t = type_name.upper()
    if t.isdigit():
        return int(t) > 24
    return t not in _STANDARD and ("RT_" + t) not in _STANDARD and t not in _BLOB_TYPES


@check(
    id="PE-024",
    title="Embedded PE, archive or encrypted blob in a resource",
    description=(
        "A resource holds an executable, an archive or a large high-entropy blob, the "
        "typical payload store of droppers (CL 4.1)."
    ),
    recommendation=(
        "Analyse the carved resource child; decrypt high-entropy blobs if a " "key is known."
    ),
    applies_to=("pe_group",),
    default_severity=Severity.MEDIUM,
    score_category=ScoreCategory.STRUCTURE,
    rule_ref="11.3/structure/high_entropy_stub",
    dedup_key="embedded_pe",
    suppresses=("GEN-009", "GEN-011"),
    attack=("T1027.009",),
    models=(PE,),
    checklist_ref="4.1",
    params={"min_blob_size": 32 * 1024, "min_entropy": 7.5},
)
def pe_resource_payload(ctx: CheckContext) -> CheckOutcome:
    """Inspect resource leaves for payload magics and encrypted blobs."""
    pe = ctx.model(PE)
    evidence: list[Evidence] = []
    escalate = False
    installer = ctx.features.installer is not None
    for r in pe.resources:
        ctx.budget.check()
        head = ctx.data.read(r.offset, 4096)
        kind = sniff(head)
        rid = f"{r.type_name}/{r.name}/{r.language}"
        if kind in _PAYLOAD_KINDS:
            dangerous = kind in ("pe", "elf")
            if kind == "zip":
                name = zip_entry_name_at(ctx.data, r.offset)
                dangerous = name is not None and (last_ext(name) or "") in EXEC_EXT
            raises = dangerous and not installer
            escalate |= raises
            evidence.append(
                ev(
                    EvidenceForm.BYTES,
                    f"{rid} size={r.size} entropy={r.entropy:.2f} magic={kind}",
                    offset=r.offset,
                    loc=LocationKind.PE_RESOURCE,
                    resource_id=rid,
                    hex_preview=hex_head(head),
                    raises=raises,
                )
            )
            if kind == "pe":
                evidence.append(
                    ev(EvidenceForm.BYTES, embedded_value("pe", r.offset), offset=r.offset)
                )
            continue
        blob_type = r.type_name.upper() in _BLOB_TYPES or custom_type(r.type_name)
        if (
            blob_type
            and r.size >= ctx.param("min_blob_size", 32 * 1024)
            and r.entropy >= ctx.param("min_entropy", 7.5)
            and kind not in ("image", "media")
        ):
            evidence.append(
                ev(
                    EvidenceForm.METRIC,
                    f"{rid} size={r.size} entropy={r.entropy:.2f} magic=none (encrypted blob?)",
                    offset=r.offset,
                    loc=LocationKind.PE_RESOURCE,
                    resource_id=rid,
                )
            )
    detail = (
        "Installer signature present; escalation suppressed." if installer and evidence else None
    )
    return finish(
        evidence,
        severity=Severity.HIGH if escalate else None,
        reason=(
            "resource contains an executable or an archive with an executable" if escalate else None
        ),
        detail=detail,
    )
