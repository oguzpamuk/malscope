"""ELF-004: LD_PRELOAD rootkit pattern (catalog 8.5).

What: a shared object (``ET_DYN``) **exports** at least three hooked libc
functions (``readdir``, ``readdir64``, ``opendir``, ``fopen``, ``open``,
``stat``, ``lstat``, ``access``, ``unlink``, ``accept``,
``pam_authenticate``, ``pam_get_item``) **and** imports ``dlsym`` (or needs
``libdl``); or the ``/etc/ld.so.preload`` string is present. Exports/imports
come from ``ElfModel.dynsym_exports/dynsym_imports``; if the analyzer only
filled ``dynsym`` that list is used for both (documented approximation).

Why: hiding mechanism of userland rootkits (CL 4.3).

Severity: high. Scored 20 points (persistence + defense evasion; ANL-27).

FP: low (debugging/profiling libraries such as ``libfaketime``).
"""

from __future__ import annotations

from malscope.checks.elf._patterns import LD_PRELOAD_FILE
from malscope.checks.gen._base import ev, finish
from malscope.checks.gen._text import hit_evidence, search_all, text_index
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import EvidenceForm, EvidenceKind, ScoreCategory, Severity
from malscope.core.modelkeys import ELF, TEXT

HOOKED = frozenset(
    [
        "readdir",
        "readdir64",
        "opendir",
        "fopen",
        "open",
        "stat",
        "lstat",
        "access",
        "unlink",
        "accept",
        "pam_authenticate",
        "pam_get_item",
    ]
)
ET_DYN = 3


@check(
    id="ELF-004",
    title="LD_PRELOAD rootkit pattern",
    description=(
        "A shared object overrides libc functions and resolves the originals via dlsym, "
        "or references /etc/ld.so.preload - the userland rootkit mechanism (CL 4.3)."
    ),
    recommendation="Inspect /etc/ld.so.preload on affected hosts; analyse the hooked functions.",
    applies_to=("elf",),
    default_severity=Severity.HIGH,
    score_category=ScoreCategory.CAPABILITY,
    rule_ref="11.3/capability/persistence",
    # ANL-27/S8: a preload rootkit is persistence + defense evasion, not a single
    # persistence signal; 20 points (score_points wins over rule_ref, ADR-18).
    score_points=20,
    attack=("T1574.006", "T1014"),
    models=(ELF,),
    checklist_ref="4.3",
    params={"min_exports": 3},
)
def elf_ld_preload_rootkit(ctx: CheckContext) -> CheckOutcome:
    """Hit on libc-hooking exports + dlsym, or the preload file string."""
    elf = ctx.model(ELF)
    exports = set(elf.dynsym_exports or elf.dynsym)
    imports = set(elf.dynsym_imports or elf.dynsym)
    evidence = []
    hooked = sorted(HOOKED & exports)
    dl = "dlsym" in imports or any(n.startswith("libdl") for n in elf.needed)
    if elf.e_type == ET_DYN and len(hooked) >= ctx.param("min_exports", 3) and dl:
        evidence += [
            ev(EvidenceForm.EXPORT, f"exports libc symbol {n}", kind=EvidenceKind.INFERRED)
            for n in hooked
        ]
        evidence.append(ev(EvidenceForm.IMPORT, "dlsym/libdl", kind=EvidenceKind.INFERRED))
    view = ctx.try_model(TEXT)
    if view is not None:
        idx = text_index(view)
        evidence += [hit_evidence(idx, h, ctx) for h in search_all(idx, (LD_PRELOAD_FILE,), ctx)]
    return finish(evidence)
