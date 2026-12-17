"""CMB-001..010: full combination -> hit; each missing condition -> passed; CAT 9.4 chain."""

from __future__ import annotations

from collections.abc import Callable, Sequence

import pytest

from malscope.core.check import CheckOutcome
from malscope.core.context import CorrelationContext, ProvisionalFinding, ScanSettings
from malscope.core.enums import (
    CheckScope,
    CheckStatus,
    EvidenceForm,
    EvidenceKind,
    LocationKind,
)
from malscope.core.enums import Severity as Sev
from malscope.core.filetypes import FileType as T
from malscope.core.models import ArtifactNode, Evidence, ExtractionRecord, Location
from malscope.correlation import (
    cmb_001_macro_autoexec_download as c1,
)
from malscope.correlation import (
    cmb_002_macro_lure as c2,
)
from malscope.correlation import (
    cmb_003_container_lnk_chain as c3,
)
from malscope.correlation import (
    cmb_004_document_looking_executable as c4,
)
from malscope.correlation import (
    cmb_005_decoded_executable_payload as c5,
)
from malscope.correlation import (
    cmb_006_full_delivery_chain as c6,
)
from malscope.correlation import (
    cmb_007_stealer_profile as c7,
)
from malscope.correlation import (
    cmb_008_ransomware_profile as c8,
)
from malscope.correlation import (
    cmb_009_packed_unsigned_loader as c9,
)
from malscope.correlation import (
    cmb_010_low_visibility as c10,
)
from malscope.testing import make_artifact

Tree = Sequence[tuple[str, T, str | None, bool]]  # (artifact_id, type, parent_id, decoded)
F = tuple[str, str, Sev] | tuple[str, str, Sev, str]  # (check_id, artifact_id, severity[, pattern])


def build(tree: Tree, findings: Sequence[F], at: str = "A-0001") -> CorrelationContext:
    arts = {
        aid: make_artifact(
            t, aid.encode(), artifact_id=aid, parent_id=p, depth=0 if p is None else 1
        )
        for aid, t, p, _ in tree
    }
    nodes = []
    for aid, _t, parent, decoded in tree:
        ext = None
        if parent is not None:
            ext = ExtractionRecord(
                "test",
                "1",
                Location(kind=LocationKind.DECODED_BLOB if decoded else LocationKind.ARCHIVE_ENTRY),
                decode_chain=("base64",) if decoded else (),
            )
        nodes.append(
            ArtifactNode(
                f"N-{aid}", aid, None if parent is None else f"N-{parent}", 0, aid, extraction=ext
            )
        )
    provs = []
    for f in findings:
        cid, aid, sev = f[0], f[1], f[2]
        pattern = f[3] if len(f) > 3 else None  # type: ignore[misc]
        ev = Evidence(
            form=EvidenceForm.PATTERN,
            value="http://payload.example.invalid/x" if cid == "STR-001" else cid,
            kind=EvidenceKind.STATIC_STRING,
            pattern_id=pattern,
        )
        provs.append(ProvisionalFinding(f"{cid}@{aid}", cid, aid, sev, sev, (ev,)))
    return CorrelationContext(
        artifact=arts[at],
        artifacts=arts,
        tree=tuple(nodes),
        findings=tuple(provs),
        settings=ScanSettings(),
    )


def assert_combo(
    fn: Callable[[CorrelationContext], CheckOutcome],
    tree: Tree,
    findings: Sequence[F],
    at: str = "A-0001",
) -> None:
    """Full combination hits; removing any single finding makes it pass."""
    out = fn(build(tree, findings, at))
    assert out.status is CheckStatus.HIT, fn.__name__
    refs = {e.value for e in out.drafts[0].evidence}
    assert all(e.form is EvidenceForm.FINDING_REF for e in out.drafts[0].evidence)
    assert refs <= {f"{f[0]}@{f[1]}" for f in findings}
    for i in range(len(findings)):
        rest = [f for j, f in enumerate(findings) if j != i]
        assert fn(build(tree, rest, at)).status is CheckStatus.PASSED, (fn.__name__, findings[i])


DOC = [("A-0001", T.OLE_OFFICE, None, False), ("A-0002", T.VBA_SOURCE, "A-0001", False)]
CHAIN = [
    ("A-0001", T.ZIP, None, False),
    ("A-0002", T.ISO, "A-0001", False),
    ("A-0003", T.LNK, "A-0002", False),
    ("A-0004", T.CMDLINE, "A-0003", False),
    ("A-0005", T.PE_DLL, "A-0002", False),
]


def test_specs_are_correlation_scope() -> None:
    for mod in (c1, c2, c3, c4, c5, c6, c7, c8, c9, c10):
        fn = next(v for k, v in vars(mod).items() if k.startswith("cmb_") and callable(v))
        spec = fn.__malscope_spec__
        assert spec.scope is CheckScope.CORRELATION and not spec.models and not spec.requires


def test_cmb001() -> None:
    assert_combo(
        c1.cmb_macro_autoexec_download,
        DOC,
        [
            ("OFF-002", "A-0002", Sev.HIGH),
            ("OFF-003", "A-0002", Sev.HIGH),
            ("OFF-004", "A-0002", Sev.MEDIUM),
        ],
    )
    assert_combo(
        c1.cmb_macro_autoexec_download,
        DOC,
        [
            ("OFF-002", "A-0002", Sev.HIGH),
            ("OFF-005", "A-0002", Sev.CRITICAL),
            ("STR-001", "A-0002", Sev.INFO),
        ],
    )
    ctx = build(
        DOC,
        [
            ("OFF-002", "A-0002", Sev.HIGH),
            ("OFF-005", "A-0002", Sev.MEDIUM),
            ("OFF-004", "A-0002", Sev.MEDIUM),
        ],
    )
    assert c1.cmb_macro_autoexec_download(ctx).status is CheckStatus.PASSED  # OFF-005 not critical


def test_cmb001_ignores_suppressed() -> None:
    ctx = build(
        DOC,
        [
            ("OFF-002", "A-0002", Sev.HIGH),
            ("OFF-003", "A-0002", Sev.HIGH),
            ("OFF-004", "A-0002", Sev.MEDIUM),
        ],
    )
    sup = tuple(
        ProvisionalFinding(
            f.ref,
            f.check_id,
            f.artifact_id,
            f.severity,
            f.severity_base,
            f.evidence,
            suppressed=f.check_id == "OFF-003",
        )
        for f in ctx.findings
    )
    ctx2 = CorrelationContext(ctx.artifact, ctx.artifacts, ctx.tree, sup, ctx.settings)
    assert c1.cmb_macro_autoexec_download(ctx2).status is CheckStatus.PASSED


def test_cmb002() -> None:
    assert_combo(
        c2.cmb_macro_lure,
        DOC,
        [("OFF-001", "A-0001", Sev.MEDIUM), ("OFF-020", "A-0001", Sev.LOW, "OFF_LURE_ENABLE")],
    )
    ctx = build(DOC, [("OFF-001", "A-0001", Sev.MEDIUM), ("OFF-020", "A-0001", Sev.INFO)])
    assert c2.cmb_macro_lure(ctx).status is CheckStatus.PASSED  # metadata only, no lure


@pytest.mark.parametrize(
    "support",
    [
        ("ARC-006", "A-0002", Sev.HIGH),
        ("LNK-002", "A-0003", Sev.HIGH),
        ("LNK-005", "A-0003", Sev.MEDIUM),
        ("SCR-005", "A-0004", Sev.CRITICAL),
    ],
)
def test_cmb003(support: F) -> None:
    assert_combo(c3.cmb_container_lnk_chain, CHAIN, [("LNK-001", "A-0003", Sev.HIGH), support])


def test_cmb003_needs_container_ancestor() -> None:
    tree = [("A-0001", T.LNK, None, False), ("A-0002", T.CMDLINE, "A-0001", False)]
    ctx = build(tree, [("LNK-001", "A-0001", Sev.HIGH), ("LNK-002", "A-0001", Sev.HIGH)])
    assert c3.cmb_container_lnk_chain(ctx).status is CheckStatus.PASSED


def test_cmb004() -> None:
    tree = [("A-0001", T.PE_EXE, None, False)]
    assert_combo(
        c4.cmb_document_looking_executable,
        tree,
        [("GEN-002", "A-0001", Sev.HIGH), ("PE-028", "A-0001", Sev.LOW)],
    )
    ctx = build(tree, [("GEN-002", "A-0001", Sev.MEDIUM), ("PE-028", "A-0001", Sev.LOW)])
    assert (
        c4.cmb_document_looking_executable(ctx).status is CheckStatus.PASSED
    )  # GEN-002 must be high
    lnk = [("A-0001", T.LNK, None, False), ("A-0002", T.CMDLINE, "A-0001", False)]
    assert_combo(
        c4.cmb_document_looking_executable,
        lnk,
        [("LNK-007", "A-0001", Sev.MEDIUM), ("SCR-005", "A-0002", Sev.CRITICAL)],
    )


def test_cmb005() -> None:
    tree = [("A-0001", T.PS1, None, False), ("A-0002", T.PE_EXE, "A-0001", True)]
    assert_combo(
        c5.cmb_decoded_executable_payload,
        tree,
        [("SCR-010", "A-0001", Sev.HIGH), ("PE-010", "A-0002", Sev.HIGH)],
    )
    ctx = build(tree, [("SCR-010", "A-0001", Sev.MEDIUM), ("PE-010", "A-0002", Sev.HIGH)])
    assert c5.cmb_decoded_executable_payload(ctx).status is CheckStatus.PASSED
    not_decoded = [("A-0001", T.PS1, None, False), ("A-0002", T.PE_EXE, "A-0001", False)]
    ctx = build(not_decoded, [("SCR-010", "A-0001", Sev.HIGH), ("PE-010", "A-0002", Sev.HIGH)])
    assert c5.cmb_decoded_executable_payload(ctx).status is CheckStatus.PASSED


def test_cmb006() -> None:
    tree = [
        ("A-0001", T.LNK, None, False),
        ("A-0002", T.CMDLINE, "A-0001", False),
        ("A-0003", T.PS1, "A-0002", True),
    ]
    assert_combo(
        c6.cmb_full_delivery_chain,
        tree,
        [
            ("SCR-004", "A-0002", Sev.MEDIUM),
            ("LNK-001", "A-0001", Sev.HIGH),
            ("SCR-012", "A-0003", Sev.MEDIUM),
        ],
    )
    far = build(
        tree,
        [
            ("SCR-004", "A-0003", Sev.MEDIUM),
            ("LNK-001", "A-0001", Sev.HIGH),
            ("STR-016", "A-0003", Sev.HIGH),
        ],
    )
    assert c6.cmb_full_delivery_chain(far).status is CheckStatus.PASSED  # grandparent: not related
    low = build(
        tree,
        [
            ("PE-016", "A-0002", Sev.LOW),
            ("LNK-001", "A-0001", Sev.HIGH),
            ("SCR-012", "A-0003", Sev.MEDIUM),
        ],
    )
    assert c6.cmb_full_delivery_chain(low).status is CheckStatus.PASSED  # PE-016 must be >= medium


def test_cmb007() -> None:
    tree = [
        ("A-0001", T.ZIP, None, False),
        ("A-0002", T.PE_EXE, "A-0001", False),
        ("A-0003", T.HTML, "A-0001", False),
    ]
    assert_combo(
        c7.cmb_stealer_profile,
        tree,
        [("PE-013", "A-0002", Sev.MEDIUM), ("HTM-004", "A-0003", Sev.MEDIUM)],
    )
    ctx = build(tree, [("STR-019", "A-0002", Sev.MEDIUM), ("STR-005", "A-0002", Sev.HIGH)])
    assert c7.cmb_stealer_profile(ctx).status is CheckStatus.PASSED  # STR-019 must be high


def test_cmb008() -> None:
    tree = [("A-0001", T.PE_EXE, None, False)]
    assert_combo(
        c8.cmb_ransomware_profile,
        tree,
        [("STR-013", "A-0001", Sev.HIGH), ("STR-020", "A-0001", Sev.HIGH)],
    )


def test_cmb009() -> None:
    tree = [("A-0001", T.PE_EXE, None, False)]
    assert_combo(
        c9.cmb_packed_unsigned_loader,
        tree,
        [
            ("PE-001", "A-0001", Sev.MEDIUM),
            ("PE-028", "A-0001", Sev.LOW),
            ("PE-010", "A-0001", Sev.HIGH),
        ],
    )
    ctx = build(
        tree,
        [
            ("PE-003", "A-0001", Sev.LOW),
            ("PE-028", "A-0001", Sev.LOW),
            ("PE-010", "A-0001", Sev.HIGH),
        ],
    )
    assert (
        c9.cmb_packed_unsigned_loader(ctx).status is CheckStatus.PASSED
    )  # PE-003 must be >= medium


def test_cmb010() -> None:
    tree = [("A-0001", T.ZIP, None, False)]
    assert_combo(c10.cmb_low_visibility, tree, [("ARC-004", "A-0001", Sev.MEDIUM)])
    ctx = build(tree, [("ARC-004", "A-0001", Sev.MEDIUM), ("ARC-005", "A-0001", Sev.HIGH)])
    assert c10.cmb_low_visibility(ctx).status is CheckStatus.PASSED  # a high finding exists


def test_catalog_94_example_chain() -> None:
    """invoice.zip > Invoice.iso > Invoice.pdf.lnk (+cmdline > decoded ps1) and hidden data.dll."""
    tree = [*CHAIN, ("A-0006", T.PS1, "A-0004", True)]
    findings: list[F] = [
        ("ARC-003", "A-0002", Sev.HIGH),
        ("ARC-006", "A-0002", Sev.HIGH),
        ("LNK-007", "A-0003", Sev.MEDIUM),
        ("GEN-002", "A-0003", Sev.HIGH),
        ("LNK-001", "A-0003", Sev.HIGH),
        ("SCR-002", "A-0004", Sev.HIGH),
        ("SCR-005", "A-0006", Sev.CRITICAL),
        ("PE-028", "A-0005", Sev.LOW),
    ]
    root = build(tree, findings)
    assert c3.cmb_container_lnk_chain(root).status is CheckStatus.HIT
    lnk = build(tree, findings, at="A-0003")
    # SCR-005 sits on the decoded grandchild, not on a direct child of the LNK.
    assert c4.cmb_document_looking_executable(lnk).status is CheckStatus.PASSED
    assert c10.cmb_low_visibility(root).status is CheckStatus.PASSED
    assert c3.cmb_container_lnk_chain.__malscope_spec__.dedup_key == "container_exec"
