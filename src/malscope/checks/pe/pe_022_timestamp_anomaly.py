"""PE-022: Timestamp anomaly (catalog 8.3).

What: ``FileHeader.TimeDateStamp`` is (a) 0; (b) more than one day after the
reference time fixed at run start (``ScanSettings.reference_time_utc``); (c)
before 1995-01-01 and not the Delphi constant ``0x2A425E19``; (d) without a
``REPRO`` debug entry (type 16), more than one year away from the export /
debug / resource directory timestamps. With ``REPRO`` (a) and (d) do not apply.
No ATT&CK mapping (CL 4.1: not T1070.006). The only clock-dependent check;
the reference time comes from the run, so results are deterministic (FR-21).

Why: manipulation or a special toolchain; valuable for clustering, weak for risk.

Severity: low.

FP: medium (reproducible builds, some compilers).
"""

from __future__ import annotations

from datetime import UTC, datetime

from malscope.checks.gen._base import ev, finish
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import EvidenceForm, ScoreCategory, Severity
from malscope.core.modelkeys import PE

_DAY = 86_400
_YEAR = 365 * _DAY
_1995 = 788_918_400
_DELPHI = 0x2A425E19
_REPRO = 16


def reference_epoch(value: str) -> int:
    """Parse the ISO-8601 reference time (``Z`` allowed) into epoch seconds."""
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return 0
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return int(dt.timestamp())


@check(
    id="PE-022",
    title="Compile timestamp anomaly",
    description=(
        "The PE timestamp is zero, in the future, implausibly old or inconsistent with "
        "directory timestamps (CL 4.1)."
    ),
    recommendation="Use the anomaly as a clustering attribute, not as risk evidence alone.",
    applies_to=("pe_group",),
    default_severity=Severity.LOW,
    score_category=ScoreCategory.STRUCTURE,
    rule_ref="11.3/structure/timestamp_versioninfo",
    dedup_key="metadata_anomaly",
    models=(PE,),
    checklist_ref="4.1",
)
def pe_timestamp_anomaly(ctx: CheckContext) -> CheckOutcome:
    """Evaluate conditions (a)-(d)."""
    pe = ctx.model(PE)
    ts = pe.timestamp
    repro = _REPRO in pe.debug_entry_types
    ref = reference_epoch(ctx.settings.reference_time_utc)
    evidence = []
    if ts == 0 and not repro:
        evidence.append(ev(EvidenceForm.FIELD, "TimeDateStamp=0"))
    if ref and ts > ref + _DAY:
        evidence.append(ev(EvidenceForm.FIELD, f"TimeDateStamp=0x{ts:08x} is in the future"))
    if 0 < ts < _1995 and ts != _DELPHI:
        evidence.append(ev(EvidenceForm.FIELD, f"TimeDateStamp=0x{ts:08x} before 1995-01-01"))
    if not repro and ts:
        for name, value in sorted(pe.directory_timestamps.items()):
            if value and abs(value - ts) > _YEAR:
                evidence.append(
                    ev(
                        EvidenceForm.FIELD,
                        f"{name} directory timestamp 0x{value:08x} differs > 1 year",
                    )
                )
    return finish(evidence)
