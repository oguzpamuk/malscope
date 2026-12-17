"""Smoke tests for the WP-1 interface contracts."""

from __future__ import annotations

import pytest

from malscope.core import CheckOutcome, CheckStatus, Severity
from malscope.core.check import check
from malscope.core.enums import EvidenceForm, ScoreCategory
from malscope.core.errors import CheckDefinitionError, SerdeError
from malscope.core.filetypes import FileType, resolve_applies_to
from malscope.core.modelkeys import PE
from malscope.core.models import CheckResult, Evidence, FindingDraft
from malscope.core.parsed import PeModel, PeSection
from malscope.core.registry import CheckRegistry
from malscope.core.serde import dumps, loads
from malscope.pipeline.stats import compute_scan_stats
from malscope.testing import make_check_context
from malscope.worker.protocol import PROTOCOL_VERSION, EventType, WorkerEvent


def _pe(sections: tuple[PeSection, ...], ep: int = 0x1000) -> PeModel:
    return PeModel(
        machine=0x14C,
        is_64bit=False,
        is_dll=False,
        is_driver=False,
        subsystem=2,
        timestamp=0,
        entry_point_rva=ep,
        image_base=0x400000,
        dll_characteristics=0,
        checksum=0,
        computed_checksum=None,
        sections=sections,
        imports=(),
        exports=(),
        resources=(),
        overlay_offset=None,
        overlay_size=0,
        has_tls_callbacks=False,
    )


def test_reference_check_pe005_hit_and_escalation() -> None:
    from malscope.checks.pe.pe_005_rwx_section import pe_rwx_section

    rwx = PeSection("UPX1", 0x1000, 0x2000, 0x400, 0x2000, 0xE0000020, 7.9)
    ctx = make_check_context(FileType.PE_EXE, models={PE: _pe((rwx,))}, check_id="PE-005")
    out = pe_rwx_section(ctx)
    assert out.status is CheckStatus.HIT
    assert out.drafts[0].severity is Severity.HIGH


def test_reference_check_pe005_passed() -> None:
    from malscope.checks.pe.pe_005_rwx_section import pe_rwx_section

    text = PeSection(".text", 0x1000, 0x2000, 0x400, 0x2000, 0x60000020, 6.1)
    ctx = make_check_context(FileType.PE_EXE, models={PE: _pe((text,))})
    assert pe_rwx_section(ctx).status is CheckStatus.PASSED


def test_spec_validation_rejects_bad_id() -> None:
    with pytest.raises(CheckDefinitionError):
        check(
            registry=CheckRegistry(),
            id="PE.SECTION.RWX",
            title="x",
            description="x",
            recommendation="x",
            applies_to=("pe_group",),
            default_severity=Severity.LOW,
            score_category=ScoreCategory.STRUCTURE,
            checklist_ref="4.1",
        )


def test_applies_to_groups_and_exclusion() -> None:
    types = resolve_applies_to(["pe_group", "!dotnet"])
    assert FileType.PE_EXE in types and FileType.DOTNET not in types


def test_outcome_invariants() -> None:
    with pytest.raises(ValueError):
        CheckOutcome(CheckStatus.HIT)
    ev = Evidence(form=EvidenceForm.STRING, value="x" * 2000)
    assert len(ev.value) == 512 and ev.truncated
    assert CheckOutcome.from_drafts([FindingDraft(evidence=(ev,))]).status is CheckStatus.HIT


def test_serde_roundtrip_and_strictness() -> None:
    res = CheckResult("PE-005", "A-0001", CheckStatus.PASSED, metrics={"patterns_evaluated": 3})
    evt = WorkerEvent(protocol=PROTOCOL_VERSION, type=EventType.HELLO, seq=1)
    assert loads(CheckResult, dumps(res)) == res
    assert loads(WorkerEvent, dumps(evt)) == evt
    with pytest.raises(SerdeError):
        loads(CheckResult, '{"check_id":"PE-005","artifact_id":"A-1","status":"bogus"}')
    with pytest.raises(SerdeError):
        loads(CheckResult, dumps(res)[:-1] + ',"evil":1}')


def test_counting_invariant() -> None:
    results = [
        CheckResult("GEN-001", "A-0001", CheckStatus.HIT),
        CheckResult("PE-005", "A-0001", CheckStatus.PASSED),
        CheckResult("GEN-001", "A-0002", CheckStatus.PASSED),
        CheckResult("PE-005", "A-0002", CheckStatus.NOT_APPLICABLE),
    ]
    stats = compute_scan_stats(
        results,
        registered_checks=2,
        artifact_ids=["A-0001", "A-0002"],
        artifact_paths={},
        artifact_types={},
    )
    assert stats.evaluated == 3 and stats.invariant_holds() and stats.coverage_ratio == 1.0
