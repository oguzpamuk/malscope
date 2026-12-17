"""ELF-007: Reverse shell / bind shell patterns (catalog 8.5).

What: ``/dev/tcp/<host>/<port>``, ``bash -i >&``, ``nc|ncat ... -e /bin/sh``,
``socat ... exec:``, ``mkfifo /tmp/x; ... | /bin/sh``, ``python -c ...
socket ... subprocess ... dup2|pty.spawn``; for ELF binaries also the import
combination ``socket`` + ``connect`` + ``dup2`` + ``execve`` with a
``/bin/sh`` string. Applies to ELF and to ``sh``/``py`` scripts (catalog type
line).

Why: remote command shell capability; rare in legitimate binaries (CL 4.5 Shell).

Severity: high.

FP: low (pentest tools).
"""

from __future__ import annotations

from malscope.checks.elf._patterns import BIN_SH, REVERSE_SHELL
from malscope.checks.gen._base import ev, finish
from malscope.checks.gen._text import hit_evidence, search_all, text_index
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import EvidenceForm, EvidenceKind, ScoreCategory, Severity
from malscope.core.modelkeys import ELF, TEXT

SHELL_IMPORTS = frozenset({"socket", "connect", "dup2", "execve"})


@check(
    id="ELF-007",
    title="Reverse or bind shell pattern",
    description="Command lines or imports implement a network-connected command shell (CL 4.5).",
    recommendation="Extract the host/port and treat it as C2; isolate affected hosts.",
    applies_to=("elf", "sh", "py"),
    default_severity=Severity.HIGH,
    score_category=ScoreCategory.CAPABILITY,
    dedup_key="reverse_shell",
    attack=("T1059.004",),
    models=(TEXT,),
    checklist_ref="4.5 Shell",
)
def elf_reverse_shell(ctx: CheckContext) -> CheckOutcome:
    """Hit on reverse-shell command patterns or the ELF import combination."""
    idx = text_index(ctx.model(TEXT))
    evidence = [hit_evidence(idx, h, ctx) for h in search_all(idx, REVERSE_SHELL, ctx)]
    elf = ctx.try_model(ELF)
    if elf is not None:
        imports = set(elf.dynsym_imports or elf.dynsym)
        if imports >= SHELL_IMPORTS:
            sh = list(search_all(idx, (BIN_SH,), ctx))
            if sh:
                evidence.append(
                    ev(
                        EvidenceForm.IMPORT,
                        "socket+connect+dup2+execve",
                        kind=EvidenceKind.INFERRED,
                    )
                )
                evidence.append(hit_evidence(idx, sh[0], ctx))
    return finish(evidence)
