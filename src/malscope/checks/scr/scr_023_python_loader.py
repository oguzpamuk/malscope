"""SCR-023: Python dynamic loading and shellcode execution (catalog 8.12).

What/why: ``marshal.loads``, ``zlib.decompress(base64.b64decode``,
``exec(zlib|base64|marshal|bytes.fromhex|codecs.decode``, ``ctypes.windll.
kernel32.VirtualAlloc/RtlMoveMemory/CreateThread``, ``mmap(... PROT_EXEC``,
``__import__('base64'...``, PyArmor. The file is never imported, compiled or
parsed into an AST; matching is regex-only.

Severity: medium; high when ``ctypes`` + executable memory (``VirtualAlloc``
or ``PROT_EXEC``) + a byte literal / ``bytearray`` / ``bytes.fromhex`` appear.

FP: medium - ``exec`` + base64 is rare but exists in legitimate packages.
"""

from __future__ import annotations

from malscope.checks.scr import _common as cm
from malscope.checks.scr import _patterns as pt
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import ScoreCategory, Severity
from malscope.core.modelkeys import SCRIPT


@check(
    id="SCR-023",
    slug="SCR.PYTHON.LOADER",
    title="Python dynamic loading / shellcode execution",
    description=(
        "The Python script loads code dynamically (marshal, exec of decoded data, __import__) "
        "or prepares executable memory via ctypes/mmap. Escalated when ctypes, executable "
        "memory and a byte payload appear together. CL 4.5 (Python)."
    ),
    recommendation="Decode embedded payloads statically; never import or run the script.",
    applies_to=("py",),
    default_severity=Severity.MEDIUM,
    score_category=ScoreCategory.CAPABILITY,
    rule_ref="11.3/capability/injection_shellcode",
    dedup_key="injection",
    attack=("T1059.006", "T1620"),
    models=(SCRIPT,),
    checklist_ref="4.5 (Python)",
)
def scr_python_loader(ctx: CheckContext) -> CheckOutcome:
    """Collect loader patterns; ctypes + exec memory + bytes escalates."""
    matches, raw = cm.scan_script(ctx, pt.PY_LOADER)
    text = cm.bounded(raw)
    triad = all(p.search(text) for p in (pt.PY_CTYPES, pt.PY_EXEC_MEM, pt.PY_BYTES))
    evidence = [cm.match_evidence(ctx, m, raw, raises=triad) for m in cm.dedupe(matches)]
    return cm.outcome(
        evidence,
        default=Severity.MEDIUM,
        severity=Severity.HIGH if triad else None,
        reason="ctypes + executable memory + byte payload" if triad else None,
        patterns_evaluated=len(pt.PY_LOADER) + 3,
    )
