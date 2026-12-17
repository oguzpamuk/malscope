r"""PE-034: Non-.NET interpreter / wrapper detection (analysis boundary) (catalog 8.3).

What: ecosystems that limit static depth - PyInstaller (cookie), Nuitka
(``__compiled__``, ``nuitka``), PyArmor (``pyarmor_runtime``, ``__pyarmor__``),
AutoIt (``AU3!EA06``), Go (``\xff Go buildinf:``), Rust (``/rustc/<40 hex>/``),
Nim (``NimMain``), Delphi (``Borland``/``Embarcadero`` + ``DVCLAL``), VB6
(``msvbvm60.dll`` import), Electron (``app.asar``). Evidence: ecosystem and the
suggested tool (CL 5 table).

Why: answers "why so few findings?" for AI and analyst; GEN-015 covers
installers, this check covers languages/wrappers.

Severity: info.

FP: not applicable.
"""

from __future__ import annotations

from typing import Final

from malscope.checks.gen._base import ev, finish, multi_find
from malscope.checks.gen._regex import register
from malscope.checks.pe._text import strings_index
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import EvidenceForm, ScoreCategory, Severity
from malscope.core.modelkeys import PE

#: (ecosystem, needle, suggested tool)
BYTE_MARKERS: Final = (
    ("PyInstaller", b"MEI\x0c\x0b\x0a\x0b\x0e", "pyinstxtractor + decompyle3/pycdc"),
    ("Nuitka", b"__compiled__", "manual RE (compiled C)"),
    ("Nuitka", b"nuitka", "manual RE (compiled C)"),
    ("PyArmor", b"pyarmor_runtime", "PyArmor unpacker research tools"),
    ("PyArmor", b"__pyarmor__", "PyArmor unpacker research tools"),
    ("AutoIt", b"AU3!EA06", "AutoIt-Ripper / Exe2Aut"),
    ("Go", b"\xff Go buildinf:", "GoReSym / redress"),
    ("Nim", b"NimMain", "Nim-aware disassembly (IDA/Ghidra scripts)"),
    ("Electron", b"app.asar", "asar extract + JS analysis"),
)
RUST_RE: Final = register("PE_RUSTC_01", r"/rustc/[0-9a-f]{40}/", flags=0, max_len=48)


@check(
    id="PE-034",
    title="Interpreter or wrapper runtime detected (analysis boundary)",
    description=(
        "The binary is built with a runtime/wrapper (Python packers, AutoIt, Go, Rust, "
        "Nim, Delphi, VB6, Electron) that limits what import-based checks can see (CL 5)."
    ),
    recommendation=(
        "Use the ecosystem-specific extraction/decompilation tool named in " "the evidence."
    ),
    applies_to=("pe_group",),
    default_severity=Severity.INFO,
    score_category=ScoreCategory.META,
    models=(PE,),
    checklist_ref="5",
)
def pe_runtime_wrapper(ctx: CheckContext) -> CheckOutcome:
    """Report detected runtimes with suggested tools."""
    pe = ctx.model(PE)
    found = multi_find(
        ctx.data, tuple(n for _, n, _ in BYTE_MARKERS), budget=ctx.budget, max_hits=1
    )
    evidence = [
        ev(EvidenceForm.BYTES, f"ecosystem={eco} suggested_tool={tool}", offset=found[needle][0])
        for eco, needle, tool in BYTE_MARKERS
        if needle in found
    ]
    idx = strings_index(ctx)
    if idx is not None:
        if RUST_RE.search(idx.text):
            evidence.append(
                ev(
                    EvidenceForm.STRING,
                    "ecosystem=Rust suggested_tool=Rust-aware RE (symbol recovery)",
                )
            )
        if ("Borland" in idx.text or "Embarcadero" in idx.text) and "DVCLAL" in idx.text:
            evidence.append(ev(EvidenceForm.STRING, "ecosystem=Delphi suggested_tool=IDR / DeDe"))
    if any(i.dll.lower() == "msvbvm60.dll" for i in pe.imports):
        evidence.append(
            ev(EvidenceForm.IMPORT, "ecosystem=VB6 suggested_tool=VB Decompiler / P-Code tools")
        )
    return finish(evidence)
