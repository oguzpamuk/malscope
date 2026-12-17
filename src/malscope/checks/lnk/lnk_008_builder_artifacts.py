"""LNK-008: Builder / machine artefacts (TrackerDataBlock) (catalog 8.11).

What/why: TrackerDataBlock ``MachineID`` (NetBIOS), the MAC address derived
from the Droid file GUID, LinkInfo volume serial and drive type, and header
times. They link shortcuts produced on the same machine (CTI pivot). Values
are not masked here (attacker infrastructure); the AI copy is redacted by
the 03 rules.

Severity: info - context only, no score.

FP: not applicable. Hit only when machine id, MAC or volume serial exists.
"""

from __future__ import annotations

from malscope.checks.lnk import _common as lk
from malscope.checks.scr import _common as cm
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import ScoreCategory, Severity
from malscope.core.modelkeys import LNK
from malscope.core.models import Evidence


@check(
    id="LNK-008",
    slug="LNK.META.TRACKER",
    title="Shortcut builder/machine artefacts",
    description=(
        "Reports the TrackerDataBlock machine id, Droid-derived MAC address, volume serial, "
        "drive type and times of the shortcut as clustering pivots. CL 4.10 (ExtraData)."
    ),
    recommendation="Use machine id and MAC to cluster shortcuts from the same builder.",
    applies_to=("lnk",),
    default_severity=Severity.INFO,
    score_category=ScoreCategory.META,
    models=(LNK,),
    checklist_ref="4.10 (ExtraData)",
)
def lnk_builder_artifacts(ctx: CheckContext) -> CheckOutcome:
    """Report tracker/volume metadata when present."""
    lnk = ctx.model(LNK)
    evidence: list[Evidence] = []
    for name, value in (
        ("LNK.TRACKER.MACHINE_ID", lnk.machine_id),
        ("LNK.TRACKER.DROID_MAC", lnk.droid_mac),
        ("LNK.LINKINFO.VOLUME_SERIAL", lnk.volume_serial),
    ):
        if value:
            evidence.append(lk.lnk_field(name, value))
    if not evidence:
        return CheckOutcome.passed()
    if lnk.drive_type is not None:
        evidence.append(lk.lnk_field("LNK.LINKINFO.DRIVE_TYPE", str(lnk.drive_type)))
    evidence += [lk.lnk_field(f"LNK.TIME.{n.upper()}", v) for n, v in lnk.file_times]
    return cm.outcome(evidence, default=Severity.INFO)
