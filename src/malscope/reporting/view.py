"""Report -> display helpers shared by the console, Markdown and HTML reporters.

Everything here returns *raw* values (numbers, enum values, malscope's own
template text and untrusted strings). Each reporter sanitises at
render time for its own context (SEC-50). Display order is by severity
(ADR-16); ``min_severity`` filters display only, never counts or scores (FR-42).

The word "clean" never appears in templates (FR-31, AC-28).
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Final

from malscope.core.enums import (
    AIStatus,
    CheckStatus,
    EvidenceForm,
    IntelStatus,
    IntelVerdict,
    Severity,
    Verdict,
)
from malscope.core.models import (
    AIScoreResult,
    CheckResult,
    Evidence,
    Finding,
    IntelIndicator,
    IntelResult,
    Report,
)

__all__ = [
    "AI_DISCLAIMER",
    "METHOD_STATEMENT",
    "NO_EVIDENCE_TEXT",
    "ProblemGroup",
    "TreeLine",
    "ai_reason_text",
    "ai_used",
    "attack_ids",
    "contribution_text",
    "coverage_text",
    "evidence_location_text",
    "finding_ref_summary",
    "grouped_problems",
    "headline",
    "human_size",
    "intel_indicators",
    "intel_result_text",
    "intel_summary",
    "intel_verdict_text",
    "problem_results",
    "score_line",
    "severity_counts_text",
    "sorted_findings",
    "suppressed_findings",
    "tree_lines",
    "verdict_text",
    "warnings",
]

METHOD_STATEMENT: Final = "Method: static analysis only; the sample was not executed."
AI_DISCLAIMER: Final = "AI rationale (model output; not verified)"
NO_EVIDENCE_TEXT: Final = "no malicious evidence found within the static scope"
SEVERITIES_DESC: Final = tuple(reversed(Severity))

_VERDICT_TEXT: Final = {
    Verdict.MALICIOUS: "MALICIOUS",
    Verdict.SUSPICIOUS: "SUSPICIOUS",
    Verdict.LIKELY_BENIGN: "LIKELY_BENIGN (within the scope of static analysis)",
    Verdict.INCONCLUSIVE: "INCONCLUSIVE (no decision could be made)",
    Verdict.NO_STATIC_EVIDENCE: f"NO_STATIC_EVIDENCE ({NO_EVIDENCE_TEXT})",
}
_REASON_TEXT: Final = {
    "offline": "AI disabled (--offline)",
    "--no-ai": "AI not used (--no-ai)",
    "config": "AI not used (configuration: ai.enabled = false)",
    "no_api_key": "MALSCOPE_AI_API_KEY is not set; deterministic score used",
    "min_severity": "AI not called: no risk-relevant finding or all below ai.min_severity",
    "circuit_open": "AI temporarily disabled (repeated errors)",
    "redaction_failed": "AI call cancelled: redaction check failed (fail-closed)",
    "payload_over_budget": "AI not called: summary did not fit the 32 KB budget",
    "tlp_red": "AI not called: case is TLP:RED (no data is sent to an external provider)",
}
_TLP_LABELS: Final = frozenset({"clear", "green", "amber", "amber+strict", "red"})


def tlp_label(report: Report) -> str | None:
    """``TLP:AMBER`` style label of the report (fixed vocabulary only; SECBUG-11)."""
    tlp = report.tlp
    return f"TLP:{tlp.upper()}" if tlp in _TLP_LABELS else None


def sorted_findings(report: Report, min_severity: Severity | None = None) -> list[Finding]:
    """Counted findings, highest severity first, then id (display order)."""
    floor = min_severity.rank if min_severity is not None else 0
    items = [f for f in report.findings if f.counts and f.severity.rank >= floor]
    return sorted(items, key=lambda f: (-f.severity.rank, f.id))


def suppressed_findings(report: Report) -> list[Finding]:
    """Suppressed findings (shown separately, never counted)."""
    return sorted((f for f in report.findings if not f.counts), key=lambda f: f.id)


def severity_counts_text(report: Report, sep: str = ", ") -> str:
    """``critical a, high b, medium c, low d, info e`` from ``finding_stats``."""
    by = report.finding_stats.by_severity
    return sep.join(f"{s.value} {by.get(s.value, 0)}" for s in SEVERITIES_DESC)


def ai_used(ai: AIScoreResult) -> bool:
    """True if a validated AI score exists."""
    return ai.status is AIStatus.OK and ai.score is not None


def ai_reason_text(ai: AIScoreResult) -> str:
    """Explanation of why the AI was not used (or its error)."""
    reason = ai.reason or ""
    if reason in _REASON_TEXT:
        return _REASON_TEXT[reason]
    return f"AI error: {ai.status.value}/{reason or 'unknown'}; deterministic score used"


def headline(report: Report) -> str:
    """One-line summary (count rules: docs/user/reading-reports.md)."""
    s = report.check_stats
    sc = report.scoring
    ai = sc.ai
    if ai_used(ai):
        verdict = ai.verdict.value if ai.verdict else "-"
        conf = ai.confidence.value if ai.confidence else "-"
        ai_part = f"AI score {ai.score}/100 ({verdict}, {conf})"
    else:
        ai_part = f"no AI score ({ai.status.value}: {ai.reason or '-'})"
    return (
        f"{s.evaluated} checks run (not applicable {s.not_applicable}, "
        f"skipped {s.skipped_total}, error {s.error}) · {report.finding_stats.total} findings "
        f"({severity_counts_text(report)}) · {ai_part} · "
        f"deterministic score {sc.deterministic.score}/100 · final score {sc.final_score}/100"
    )


def score_line(report: Report) -> str:
    """AIS §5.4 console score line."""
    sc = report.scoring
    ai = sc.ai
    parts: list[str] = []
    if ai_used(ai):
        conf = ai.confidence.value if ai.confidence else "-"
        parts.append(f"AI {ai.score}/100 (confidence: {conf})")
    parts.append(f"deterministic {sc.deterministic.score}/100")
    parts.append(f"FINAL {sc.final_score}/100")
    src = f"source: {sc.final_score_source.value}"
    if sc.clamped and sc.floor_reason:
        src += f" — floor {sc.floor}: {', '.join(sc.floor_reason)}"
    elif sc.clamped:
        src += " — injection: cannot go below the deterministic score"
    if not ai_used(ai):
        src += f" — {ai_reason_text(ai)}"
    line = " · ".join(parts) + f"  [{src}]"
    if "score_divergence" in sc.warnings:
        line += "  ⚠ score_divergence"
    return line


def verdict_text(verdict: Verdict) -> str:
    """Verdict with its explanation (never the word "clean")."""
    return _VERDICT_TEXT[verdict]


def coverage_text(report: Report) -> str:
    """``98.3%`` style coverage ratio."""
    return f"{report.check_stats.coverage_ratio * 100:.1f}%"


def human_size(n: int) -> str:
    """Human-readable byte size."""
    size = float(n)
    for unit in ("B", "KB", "MB", "GB"):
        if size < 1024 or unit == "GB":
            return f"{size:.0f} {unit}" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024
    return f"{n} B"


def warnings(report: Report) -> list[str]:
    """Warning lines (coverage, AI not used, limits, incomplete, divergence)."""
    out: list[str] = []
    s = report.check_stats
    if s.coverage_ratio < 0.90:
        out.append(f"Coverage {coverage_text(report)} (< 90%): results may be incomplete.")
    if s.missing_dependencies:
        out.append("Missing optional packages: " + ", ".join(s.missing_dependencies))
    sc = report.scoring
    if not ai_used(sc.ai):
        out.append(ai_reason_text(sc.ai))
    if "score_divergence" in sc.warnings:
        out.append("AI and deterministic scores differ by more than 30 points (score_divergence).")
    if sc.injection_detected:
        out.append(
            "Prompt-injection pattern detected in the sample;"
            " the AI score cannot go below the deterministic score."
        )
    if report.limit_events:
        out.append(f"{len(report.limit_events)} resource limit(s) reached.")
    if report.analysis_incomplete:
        out.append(
            "Analysis incomplete (analysis_incomplete): " + "; ".join(report.incomplete_reasons)
        )
    if report.integrity_error:
        out.append("Integrity error: the sample changed during analysis.")
    shown = set(sc.warnings)  # scoring codes are already explained above
    out.extend(f"Warning: {w}" for w in report.warnings if w not in shown)
    return out


def problem_results(report: Report) -> list[CheckResult]:
    """Skipped and errored check results (coverage section)."""
    return sorted(
        (r for r in report.check_results if r.status in (CheckStatus.SKIPPED, CheckStatus.ERROR)),
        key=lambda r: (r.status.value, r.check_id, r.artifact_id),
    )


@dataclass(frozen=True, slots=True)
class ProblemGroup:
    """Skipped/errored results aggregated by ``(check, status, reason)`` (ANL-16)."""

    check_id: str
    status: str
    reason: str
    count: int
    artifact_ids: tuple[str, ...]
    detail: str


#: Artifacts listed per problem group (the count says the rest).
PROBLEM_ARTIFACTS_SHOWN: Final = 5


def grouped_problems(report: Report) -> list[ProblemGroup]:
    """One row per ``(check, status, reason, detail)`` instead of one per artifact (ANL-16)."""
    groups: dict[tuple[str, str, str, str], list[str]] = defaultdict(list)
    for r in problem_results(report):
        reason = r.skip_reason.value if r.skip_reason else "-"
        groups[(r.check_id, r.status.value, reason, r.detail or "-")].append(r.artifact_id)
    return [
        ProblemGroup(cid, status, reason, len(ids), tuple(ids[:PROBLEM_ARTIFACTS_SHOWN]), detail)
        for (cid, status, reason, detail), ids in sorted(groups.items())
    ]


def contribution_text(report: Report, finding: Finding) -> str | None:
    """``"11.9 = 20 (rule_ref) x 0.7 (static-string) x 0.85 (confidence medium)"`` (ANL-22)."""
    row = next(
        (c for c in report.scoring.deterministic.contributions if c.finding_id == finding.id),
        None,
    )
    if row is None:
        return None
    parts = [f"{row.points:g} = {row.base:g} ({row.base_source})"]
    if row.evidence_factor is not None:
        parts.append(f"{row.evidence_factor:g} ({row.evidence_kind.value})")
    if row.confidence_factor is not None and row.confidence_factor != 1.0:
        parts.append(f"{row.confidence_factor:g} (confidence {finding.confidence.value})")
    elif row.evidence_factor is None and row.factor != 1.0:
        parts.append(f"{row.factor:g}")
    text = " x ".join(parts)
    return f"{text}; {row.note}" if row.note else text


def finding_ref_summary(report: Report, ev: Evidence) -> str:
    """One-line summary of the finding a CMB evidence item cites (ANL-22).

    ``F-0005`` -> ``OFF-002 Sub Document_Open (Module1:L1)``; empty for other forms.
    """
    if ev.form is not EvidenceForm.FINDING_REF:
        return ""
    target = next((f for f in report.findings if f.id == ev.value), None)
    if target is None:
        return ""
    first = target.evidence[0] if target.evidence else None
    if first is None:
        return target.check_id
    where = evidence_location_text(first)
    value = first.value if len(first.value) <= 80 else first.value[:80] + "…"
    return f"{target.check_id} {value}" + (f" ({where})" if where else "")


def evidence_location_text(ev: Evidence) -> str:
    """``Module1:L8 @0x1d9`` style location of an evidence item (ANL-22)."""
    loc = ev.location
    if loc is None:
        return ""
    out = []
    if loc.path and loc.line is not None:
        out.append(f"{loc.path}:L{loc.line}")
    elif loc.path:
        out.append(loc.path)
    elif loc.line is not None:
        out.append(f"L{loc.line}")
    if loc.offset is not None:
        out.append(f"@0x{loc.offset:x}")
    return " ".join(out)


def attack_ids(report: Report) -> list[tuple[str, list[str]]]:
    """``[(technique, [finding ids])]`` sorted by technique."""
    by: dict[str, list[str]] = defaultdict(list)
    for f in report.findings:
        if f.counts:
            for t in f.attack:
                by[t].append(f.id)
    return sorted((t, sorted(ids)) for t, ids in by.items())


@dataclass(frozen=True, slots=True)
class TreeLine:
    """One rendered line of the artifact tree (``prefix`` is malscope's own drawing)."""

    prefix: str
    name: str
    type_label: str
    note: str = ""


def tree_lines(report: Report, max_lines: int = 30) -> tuple[list[TreeLine], int]:
    """Return tree lines (depth-first) and the number of lines left out."""
    types = {a.id: a.real_type.value for a in report.artifacts}
    children: dict[str | None, list[str]] = defaultdict(list)
    nodes = {n.node_id: n for n in report.tree}
    for n in report.tree:
        children[n.parent_node_id].append(n.node_id)
    out: list[TreeLine] = []

    def walk(node_ids: Sequence[str], indent: str, is_root: bool) -> None:
        for i, nid in enumerate(node_ids):
            n = nodes[nid]
            last = i == len(node_ids) - 1
            name = n.path.split(" > ")[-1] if n.path else n.artifact_id
            note = "duplicate" if n.duplicate else "cycle" if n.cycle else ""
            if n.not_analyzed_reason is not None:
                note = f"not analysed: {n.not_analyzed_reason.value}"
            branch = "" if is_root else ("└─ " if last else "├─ ")
            out.append(TreeLine(indent + branch, name, types.get(n.artifact_id, "?"), note))
            nxt = indent if is_root else indent + ("   " if last else "│  ")
            walk(children.get(nid, []), nxt, False)

    walk(children.get(None, []), "", True)
    return out[:max_lines], max(len(out) - max_lines, 0)


# --------------------------------------------------------------------------- #
# Threat intelligence
# --------------------------------------------------------------------------- #
_INTEL_VERDICT: Final = {
    IntelVerdict.MALICIOUS: "MALICIOUS",
    IntelVerdict.SUSPICIOUS: "SUSPICIOUS",
    IntelVerdict.CLEAN: "clean",
    IntelVerdict.NOT_FOUND: "not found",
    IntelVerdict.ERROR: "error",
    IntelVerdict.SKIPPED: "skipped",
}
_INTEL_SOURCE: Final = {
    "virustotal": "VirusTotal",
    "malwarebazaar": "MalwareBazaar",
    "urlhaus": "URLhaus",
    "threatfox": "ThreatFox",
    "abuseipdb": "AbuseIPDB",
}


def intel_verdict_text(verdict: IntelVerdict) -> str:
    """``MALICIOUS`` / ``SUSPICIOUS`` / ``clean`` / ``not found`` / ``error`` / ``skipped``."""
    return _INTEL_VERDICT[verdict]


def intel_source_name(source: str) -> str:
    """Display name of a provider id."""
    return _INTEL_SOURCE.get(source, source)


def intel_result_text(result: IntelResult) -> str:
    """One provider's answer, e.g. ``VirusTotal 45/72 (trojan.agenttesla)``.

    The label is provider-supplied (untrusted); renderers escape the whole text.
    """
    name = intel_source_name(result.source)
    v = result.verdict
    if v in (IntelVerdict.ERROR, IntelVerdict.SKIPPED):
        text = f"{name} {_INTEL_VERDICT[v]}" + (f" ({result.note})" if result.note else "")
    elif result.source == "virustotal" and result.total:
        text = f"{name} {result.detections or 0}/{result.total}"
    elif v is IntelVerdict.NOT_FOUND:
        text = f"{name} not found"
    else:
        text = f"{name} {_INTEL_VERDICT[v]}"
    if result.label and v not in (IntelVerdict.ERROR, IntelVerdict.SKIPPED):
        text += f" ({result.label})"
    return text + (" [cached]" if result.cached else "")


def intel_indicators(report: Report) -> tuple[IntelIndicator, ...]:
    """Looked-up indicators, worst verdict first (stable within a verdict)."""
    ti = report.threat_intel
    if ti is None:
        return ()
    return tuple(sorted(ti.indicators, key=lambda i: i.verdict.rank))


def intel_summary(report: Report) -> str | None:
    """One line for the threat-intelligence stage, ``None`` when it did not run."""
    ti = report.threat_intel
    if ti is None:
        return None
    if ti.status is not IntelStatus.DONE:
        text = f"not used: {ti.reason}" if ti.reason else f"not used ({ti.status.value})"
        if ti.status is IntelStatus.NO_CANDIDATES and ti.not_selected:
            text += f" ({ti.not_selected} IOC(s) below the importance threshold)"
        return text
    counts: dict[IntelVerdict, int] = defaultdict(int)
    for ind in ti.indicators:
        counts[ind.verdict] += 1
    parts = [f"{len(ti.indicators)} indicator(s) looked up"]
    parts += [f"{n} {_INTEL_VERDICT[v]}" for v in IntelVerdict for n in [counts[v]] if n]
    sources = ", ".join(intel_source_name(p) for p in ti.providers)
    text = " · ".join(parts) + f" ({sources})"
    if ti.not_selected:
        text += f" · {ti.not_selected} other IOC(s) not looked up"
    return text
