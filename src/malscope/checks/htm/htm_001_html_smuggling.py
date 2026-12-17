"""HTM-001: HTML smuggling - Blob + download trigger (catalog 8.14).

What/why: in the same document (a) Blob creation (``new Blob(``, ``new
File([``, ``Uint8Array``/``ArrayBuffer`` + ``charCodeAt``), (b) a download
trigger (``URL.createObjectURL``, ``.download=``, ``msSaveOrOpenBlob``,
``.click()``, ``<a download=``) and (c) >= 10 KB embedded data. All three are
required. Building ZIP/ISO/EXE files inside the browser bypasses gateways.

Severity: high; critical when the blob decoded from this artifact (decoded
child, HTM-002 extraction) is in ``EXEC_TYPES`` or is an archive/disk image.

FP: medium - client-side export features (CSV/PDF blobs stay high).
"""

from __future__ import annotations

from dataclasses import replace

from malscope.checks.htm import _common as hc
from malscope.checks.htm import _patterns as pt
from malscope.checks.scr import _common as cm
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import ScoreCategory, Severity
from malscope.core.filetypes import EXEC_TYPES
from malscope.core.models import Evidence


@check(
    id="HTM-001",
    slug="HTM.SMUGGLING.BLOB_DOWNLOAD",
    title="HTML smuggling: Blob construction with download trigger",
    description=(
        "The page builds a Blob/File from embedded data (>= 10 KB) and triggers a download, "
        "assembling a file inside the browser to bypass gateways. Critical when the decoded "
        "payload is executable or a container. CL 4.21, 4.22."
    ),
    recommendation="Analyse the decoded payload child; block the attachment.",
    applies_to=("html", "svg", "html_script"),
    default_severity=Severity.HIGH,
    score_category=ScoreCategory.DELIVERY,
    rule_ref="11.3/delivery/container_executable",
    dedup_key="smuggling",
    attack=("T1027.006", "T1027.017"),
    checklist_ref="4.21, 4.22",
)
def htm_html_smuggling(ctx: CheckContext) -> CheckOutcome:
    """Require blob creation, download trigger and large data together."""
    text = hc.page_text(ctx)
    blob = cm.find_all(ctx, pt.BLOB_CREATE, text, max_hits=3)
    trig = cm.find_all(ctx, pt.DOWNLOAD_TRIGGER, text, max_hits=3)
    large = pt.ATOB_LARGE.search(text) or pt.LARGE_LITERAL.search(text)
    if not (blob and trig and large):
        return CheckOutcome.passed(
            patterns_evaluated=len(pt.BLOB_CREATE) + len(pt.DOWNLOAD_TRIGGER) + 1
        )
    evidence: list[Evidence] = [
        cm.match_evidence(ctx, m, text, location_kind=hc.LOC) for m in cm.dedupe(blob + trig)
    ]
    # Offset-free value (offset in ``offsets``): the page and its inline-script child
    # then share it and aggregate member echo keeps one finding (ANL-11).
    evidence.append(
        replace(
            cm.metric_evidence(f"embedded_data_chars={len(large.group(0))}"),
            offsets=(large.start(),),
        )
    )
    if name := pt.DOWNLOAD_NAME.search(text):
        evidence.append(cm.field_evidence("download_name", name.group(1)))
    payloads = [
        c for c in cm.decoded_children(ctx) if c.real_type in EXEC_TYPES | cm.CONTAINER_TYPES
    ]
    evidence += [cm.child_evidence(c, raises=True) for c in payloads]
    return cm.outcome(
        evidence,
        default=Severity.HIGH,
        severity=Severity.CRITICAL if payloads else None,
        reason="decoded blob is executable or an archive/disk image" if payloads else None,
        patterns_evaluated=len(pt.BLOB_CREATE) + len(pt.DOWNLOAD_TRIGGER) + 1,
    )
