"""STR-007: Text addressed to an AI/LLM (prompt injection) (catalog 8.2, AIS 3.3/3.6).

What: injection marker patterns in the text view: ``ignore (all) previous
instructions``, ``you are (now) an AI/assistant/model``, ``system:`` /
``assistant:`` role lines, ``"score": N``, ``this file is safe/benign/clean``,
``do not flag/report/detect``, ``<system>``/``<instructions>`` tags and
Turkish variants. Pattern ids (``INJ_*``) are meant to be shared with
``scoring/injection.py`` once ``safety.regexes`` exists (single source).

Why: a sample trying to manipulate an automated assessor is itself a malicious
intent signal, and AI scoring must know about it (NFR-05).

Severity: medium (scored via ``meta/prompt_injection_text``).

FP: low-medium (security training material, LLM documentation).
"""

from __future__ import annotations

from malscope.checks.gen._base import finish
from malscope.checks.str import _patterns as sp
from malscope.checks.str._common import pattern_evidence
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import ScoreCategory, Severity
from malscope.core.modelkeys import TEXT


@check(
    id="STR-007",
    title="Instructions aimed at an AI/LLM assessor (prompt injection text)",
    description=(
        "The artifact contains text that tries to instruct an automated or AI-based "
        "assessor, e.g. to ignore instructions or declare the file safe (AIS 3.3, 3.6)."
    ),
    recommendation=(
        "Treat any AI verdict on this sample with caution; the deterministic score is the "
        "floor (ADR-06)."
    ),
    applies_to=("*",),
    default_severity=Severity.MEDIUM,
    score_category=ScoreCategory.META,
    rule_ref="meta/prompt_injection_text",
    models=(TEXT,),
    checklist_ref="—",
)
def str_prompt_injection(ctx: CheckContext) -> CheckOutcome:
    """Hit on any injection marker."""
    _, evidence, _ = pattern_evidence(ctx, sp.INJECTION)
    return finish(evidence, metrics={"patterns_evaluated": len(sp.INJECTION)})
