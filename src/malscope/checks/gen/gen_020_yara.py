"""GEN-020: YARA rule file match (catalog 8.1, PRD FR-19, AC-07).

What: every configured YARA rule directory (``ScanSettings.yara_rule_dirs``,
already resolved by the config layer) is compiled **once per worker**
(``functools.cache``; ``includes=False``) and matched against the artifact with
``timeout=10``. Every matching rule is one evidence item: rule name, namespace,
meta ``family``/``class``/``score`` and the first three string offsets. The
finding severity is the highest rule severity:

* ``class=family`` or ``score >= 80`` -> critical,
* ``class=technique`` or ``score`` 60-79 -> high,
* ``class=hunting``, no meta or ``score < 60`` -> medium (base).

One check regardless of rule count (K3); ``metrics.yara_rules_evaluated`` is
the number of compiled rules.

Why: a verified family rule is an override class (CL 11.2); hunting rules are
weak signals (CL 3.6, 11.3).

Severity: rule-dependent (see above), base medium.

FP: depends on rule quality; rules without meta therefore start at medium.

Applies only when YARA rule directories are configured (``not_applicable``
otherwise: no rules is not a coverage loss, ANL-16). Requires ``yara-python``;
with rules but without the package the engine reports
``skipped:missing_dependency``.
"""

from __future__ import annotations

import functools
import os
from pathlib import PurePath
from typing import Any

from malscope.checks.gen._base import ev, finish
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import EvidenceForm, EvidenceKind, ScoreCategory, Severity
from malscope.core.models import Evidence

_RULE_SUFFIXES = (".yar", ".yara")


def _rule_files(dirs: tuple[str, ...]) -> dict[str, str]:
    files: dict[str, str] = {}
    for d in dirs:
        try:
            entries = sorted(os.scandir(d), key=lambda e: e.name)
        except OSError:
            continue
        for entry in entries:
            if entry.is_file(follow_symlinks=False) and entry.name.lower().endswith(_RULE_SUFFIXES):
                namespace = f"{PurePath(d.rstrip('/')).name}/{entry.name}"
                files[namespace] = entry.path
    return files


@functools.cache
def compiled_rules(dirs: tuple[str, ...]) -> tuple[Any, int]:
    """Compile rules once per worker; return ``(rules, rule_count)``."""
    files = _rule_files(dirs)
    if not files:
        return None, 0
    # Static import of a fixed module name (SEC-31); CheckSpec.requires makes the
    # engine skip this check with missing_dependency before we get here.
    import yara

    rules = yara.compile(filepaths=files, includes=False)
    return rules, sum(1 for _ in rules)


def rule_severity(meta: dict[str, Any]) -> Severity:
    """Map rule meta to a severity (catalog GEN-020)."""
    cls = str(meta.get("class", "")).lower()
    try:
        score = int(meta.get("score", -1))
    except (TypeError, ValueError):
        score = -1
    if cls == "family" or score >= 80:
        return Severity.CRITICAL
    if cls == "technique" or 60 <= score < 80:
        return Severity.HIGH
    return Severity.MEDIUM


def _offsets(match: Any) -> tuple[int, ...]:
    out: list[int] = []
    for s in getattr(match, "strings", ()):
        instances = getattr(s, "instances", None)
        if instances is not None:
            out.extend(int(i.offset) for i in instances)
        elif isinstance(s, tuple) and s:
            out.append(int(s[0]))
        if len(out) >= 3:
            break
    return tuple(out[:3])


@check(
    id="GEN-020",
    title="YARA rule match",
    description=(
        "A rule from the configured YARA rule set matched the artifact; family rules are "
        "verified-family evidence, hunting rules are weak signals (CL 3.6, 10.2)."
    ),
    recommendation="Review the matching rules and their meta; confirm family attribution.",
    applies_to=("*",),
    default_severity=Severity.MEDIUM,
    score_category=ScoreCategory.CAPABILITY,
    rule_ref="11.3/capability/yara_hunting",
    requires=("yara-python",),
    requires_settings=("yara_rule_dirs",),
    checklist_ref="3.6, 10.2",
)
def gen_yara(ctx: CheckContext) -> CheckOutcome:
    """Match the compiled rule set and map rule meta to severity."""
    rules, count = compiled_rules(tuple(ctx.settings.yara_rule_dirs))
    if rules is None:
        return CheckOutcome.passed(yara_rules_evaluated=0)
    matches = rules.match(data=ctx.data.read(0, ctx.data.size), timeout=10)
    evidence: list[Evidence] = []
    top = Severity.MEDIUM
    attack: list[str] = []
    for m in matches:
        meta = dict(getattr(m, "meta", {}) or {})
        sev = rule_severity(meta)
        top = Severity.max_of(top, sev)
        if meta.get("mitre_attack"):
            attack.extend(str(meta["mitre_attack"]).replace(" ", "").split(","))
        offsets = _offsets(m)
        item = ev(
            EvidenceForm.PATTERN,
            f"rule={m.rule} namespace={m.namespace} family={meta.get('family', '-')} "
            f"class={meta.get('class', '-')} score={meta.get('score', '-')} severity={sev.value}",
            kind=EvidenceKind.STATIC_STRUCTURE,
            offset=offsets[0] if offsets else None,
            pattern_id=f"yara:{m.rule}"[:64],
            raises=sev is not Severity.MEDIUM,
        )
        evidence.append(item)
    escalated = top is not Severity.MEDIUM
    return finish(
        evidence,
        severity=top if escalated else None,
        reason=f"highest matching rule severity is {top.value}" if escalated else None,
        extra_attack=tuple(dict.fromkeys(a for a in attack if a)),
        metrics={"yara_rules_evaluated": count},
    )
