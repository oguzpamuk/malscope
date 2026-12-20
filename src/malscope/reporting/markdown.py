r"""Markdown report (PRD FR-39, SEC-54, 05_ARCHITECTURE §14.4).

Every untrusted value (sample- or LLM-derived) is rendered with
:func:`for_markdown`: inline values become code spans whose delimiter is
longer than any backtick run inside (and ``| < > [ ] ! \\`` are escaped),
multi-line values become fenced blocks. Untrusted data never appears in
``[..](..)`` or ``![..](..)`` syntax; IOCs are defanged; the report has no
links at all.
"""

from __future__ import annotations

from malscope import CATALOG_VERSION
from malscope.core.enums import Severity
from malscope.core.models import Finding, Report
from malscope.reporting import view
from malscope.reporting.base import REPORTERS
from malscope.safety.render import for_markdown, for_name

__all__ = ["MarkdownReporter"]


def _c(value: object, max_len: int | None = 300) -> str:
    return for_markdown(value, "inline", max_len)


def _cn(value: object, max_len: int | None = 300) -> str:
    """File / artifact names and paths (BUG-13): code span, ``name.ext`` not defanged."""
    return for_markdown(for_name(value, max_len), "inline", None, defang_iocs=False)


def _row(*cells: str) -> str:
    return "| " + " | ".join(cells) + " |"


class MarkdownReporter:
    """Human-readable Markdown report."""

    name = "md"
    extension = "md"

    def __init__(self, *, min_severity: Severity | None = None) -> None:
        """``min_severity`` filters the displayed findings only (FR-42)."""
        self.min_severity = min_severity

    def render(self, report: Report) -> str:
        """Return the Markdown document."""
        out: list[str] = []
        out += self._bluf(report)
        out += self._identity(report)
        out += self._tree(report)
        out += self._findings(report)
        out += self._suppressed(report)
        out += self._attack_iocs(report)
        out += self._intel(report)
        out += self._score(report)
        out += self._coverage(report)
        out.append(f"---\n\n_{view.METHOD_STATEMENT}_\n")
        return "\n".join(out)

    # ------------------------------------------------------------------ #
    @staticmethod
    def _bluf(report: Report) -> list[str]:
        sc = report.scoring
        lines = [
            f"# malscope report: {_cn(report.target.name_display, 255)}",
            "",
            *([f"**{view.tlp_label(report)}**", ""] if view.tlp_label(report) else []),
            "## Summary (BLUF)",
            "",
            f"- **Verdict:** {view.verdict_text(sc.verdict)} · risk **{sc.risk_level.value}**"
            f" · confidence **{sc.confidence.value}**",
            f"- **Score:** {_c(view.score_line(report), None)}",
            f"- {_c(view.headline(report), None)}",
        ]
        if report.finding_stats.total == 0:
            lines.append(
                f"- {view.NO_EVIDENCE_TEXT.capitalize()}"
                f" (coverage {view.coverage_text(report)})."
            )
        for w in view.warnings(report):
            lines.append(f"- ⚠ {_c(w, 400)}")
        return [*lines, ""]

    @staticmethod
    def _identity(report: Report) -> list[str]:
        root = report.artifacts[0] if report.artifacts else None
        t = report.tool
        return [
            "## Sample identity",
            "",
            _row("Field", "Value"),
            _row("---", "---"),
            _row("Name", _cn(report.target.name_display, 255)),
            _row("SHA256", _c(report.target.sha256_before, 64)),
            _row("Size", view.human_size(report.target.size)),
            _row("Real type", _c(root.real_type.value if root else "?", 40)),
            _row(
                "Claimed extension",
                _c((root.type_info.claimed_extension if root else None) or "-", 40),
            ),
            _row("Tool / catalog", f"{_c(t.tool_version, 40)} / {_c(CATALOG_VERSION, 20)}"),
            _row("Run", f"{_c(report.run_id, 40)} · {_c(report.started_at, 40)}"),
            "",
        ]

    @staticmethod
    def _tree(report: Report) -> list[str]:
        lines, rest = view.tree_lines(report, 200)
        body = "\n".join(
            f"{tl.prefix}{for_name(tl.name, None)}  [{tl.type_label}]"
            + (f"  ({for_name(tl.note, None)})" if tl.note else "")
            for tl in lines
        )
        if rest:
            body += f"\n… (+{rest})"
        return ["## Artifact tree", "", for_markdown(body, "block", None, defang_iocs=False), ""]

    def _findings(self, report: Report) -> list[str]:
        items = view.sorted_findings(report, self.min_severity)
        lines = ["## Findings", ""]
        if not items:
            lines += ["No findings to show.", ""]
            return lines
        lines += [
            _row("ID", "Severity", "Check", "Title", "Artifact"),
            _row("---", "---", "---", "---", "---"),
        ]
        for f in items:
            lines.append(
                _row(
                    _c(f.id, 12),
                    f.severity.value.upper(),
                    _c(f.check_id, 12),
                    _c(f.title, 160),
                    _cn(f.artifact_paths[0] if f.artifact_paths else f.artifact_id, 160),
                )
            )
        lines.append("")
        for f in items:
            lines += self._detail(f, view.contribution_text(report, f), report)
        return lines

    @staticmethod
    def _detail(
        f: Finding, contribution: str | None = None, report: Report | None = None
    ) -> list[str]:
        lines = [
            f"### {_c(f.id, 12)} {_c(f.check_id, 12)} — {f.severity.value.upper()}",
            "",
            f"- **Title:** {_c(f.title, 200)}",
            f"- **Confidence / evidence kind / category:** {f.confidence.value}"
            f" / {f.evidence_kind.value}"
            f" / {f.score_category.value}",
            f"- **Description:** {_c(f.description, 600)}",
            f"- **Recommendation:** {_c(f.recommendation, 600)}",
        ]
        if f.severity_reason:
            lines.append(f"- **Severity reason:** {_c(f.severity_reason, 300)}")
        if f.severity_rationale:
            lines.append(f"- **Base severity rationale:** {_c(f.severity_rationale, 600)}")
        if f.fp_note:
            lines.append(f"- **FP note:** {_c(f.fp_note, 400)}")
        if contribution:
            lines.append(f"- **Score contribution:** {_c(contribution, 300)}")
        if f.attack:
            lines.append("- **ATT&CK:** " + ", ".join(_c(a, 20) for a in f.attack))
        for p in f.artifact_paths:
            lines.append(f"- **Location:** {_c(p, 300)}")
        if f.injection_marker:
            lines.append(
                "- ⚠ The evidence contains a prompt-injection pattern (shown as data only)."
            )
        lines.append(f"- **Evidence** ({len(f.evidence)}/{f.evidence_total or len(f.evidence)}):")
        for ev in f.evidence:
            where = view.evidence_location_text(ev)
            loc = f" ({_c(where, 200)})" if where else ""
            ref = view.finding_ref_summary(report, ev) if report is not None else ""
            loc += f" → {_c(ref, 200)}" if ref else ""
            lines.append(f"  - {_c(ev.form.value, 20)} {_c(ev.value, 520)}{loc}")
        return [*lines, ""]

    @staticmethod
    def _suppressed(report: Report) -> list[str]:
        items = view.suppressed_findings(report)
        if not items:
            return []
        lines = ["## Suppressed findings (not counted or scored)", ""]
        lines += [
            f"- {_c(f.id, 12)} {_c(f.check_id, 12)}"
            f" {_c(f.title, 160)} → suppressed by {_c(f.suppressed_by, 12)}"
            for f in items
        ]
        return [*lines, ""]

    @staticmethod
    def _attack_iocs(report: Report) -> list[str]:
        lines = ["## ATT&CK techniques", ""]
        attack = view.attack_ids(report)
        lines += [f"- {_c(t, 20)}: " + ", ".join(_c(i, 12) for i in ids) for t, ids in attack] or [
            "-"
        ]
        lines += ["", "## IOCs (defanged)", ""]
        if report.iocs:
            lines += [_row("Kind", "Value", "Artifact"), _row("---", "---", "---")]
            lines += [
                _row(_c(i.kind, 20), _c(i.value, 300), _c(i.artifact_id, 12)) for i in report.iocs
            ]
        else:
            lines.append("-")
        return [*lines, ""]

    @staticmethod
    def _intel(report: Report) -> list[str]:
        summary = view.intel_summary(report)
        if summary is None:
            return []
        lines = ["## Threat intelligence (passive lookups)", "", _c(summary, 400), ""]
        items = view.intel_indicators(report)
        if items:
            lines += [
                _row("Verdict", "Kind", "Indicator", "Why looked up", "Answers"),
                _row("---", "---", "---", "---", "---"),
            ]
            lines += [
                _row(
                    f"**{view.intel_verdict_text(i.verdict)}**",
                    _c(i.kind, 10),
                    _c(i.value, 300),
                    _c(i.reason, 120),
                    "<br>".join(_c(view.intel_result_text(r), 200) for r in i.results) or "-",
                )
                for i in items
            ]
            lines += ["", "_Provider permalinks are in the JSON report._"]
        return [*lines, ""]

    @staticmethod
    def _score(report: Report) -> list[str]:
        sc = report.scoring
        det = sc.deterministic
        lines = [
            "## Score explanation",
            "",
            f"- Final: **{sc.final_score}/100** (source `{sc.final_score_source.value}`,"
            f" clamped: {'yes' if sc.clamped else 'no'})",
            f"- Deterministic ({_c(det.version, 20)}, calibrated: {det.weights_calibrated}):"
            f" **{det.score}/100** (raw total {det.raw_total})",
            f"- Floor: {sc.floor}"
            + (
                " (" + ", ".join(_c(i, 12) for i in sc.floor_reason) + ")"
                if sc.floor_reason
                else ""
            ),
            "",
            _row("Category", "Raw", "Cap", "Result"),
            _row("---", "---", "---", "---"),
        ]
        lines += [
            _row(c.category.value, f"{c.raw:g}", f"[{c.cap_min}, {c.cap_max}]", f"{c.capped:g}")
            for c in det.categories
        ]
        lines += [
            "",
            _row(
                "Finding",
                "Check",
                "Category",
                "Base points",
                "Source",
                "Evidence",
                "Factor",
                "Points",
                "Note",
            ),
            _row(*(["---"] * 9)),
        ]
        lines += [
            _row(
                _c(r.finding_id, 12),
                _c(r.check_id, 12),
                r.category.value,
                f"{r.base:g}",
                _c(r.base_source, 20),
                r.evidence_kind.value,
                f"{r.factor:g}",
                f"{r.points:g}",
                _c(r.note, 120) if r.note else "",
            )
            for r in det.contributions
        ]
        if sc.policy_applied:
            lines += ["", "**Policy rules applied:**", ""]
            lines += [
                f"- {_c(p.code, 40)}: {p.before} → {p.after} ({_c(p.reason, 200)})"
                for p in sc.policy_applied
            ]
        ai = sc.ai
        lines += ["", f"### {view.AI_DISCLAIMER}", ""]
        meta = (
            f"status `{ai.status.value}` · provider"
            f" {_c(ai.provider, 40)} · model {_c(ai.model, 60)}"
            f" · prompt {_c(ai.prompt_version, 40)} · attempts {ai.attempts} · {ai.latency_ms} ms"
            f" · token {ai.usage.input_tokens}/{ai.usage.output_tokens}"
            f" · payload {ai.payload_bytes} B ({_c(ai.payload_sha256 or '-', 64)})"
        )
        lines += [f"- {meta}"]
        if view.ai_used(ai):
            lines.append(
                f"- AI score: **{ai.score}/100** ({ai.verdict.value if ai.verdict else '-'},"
                f" {ai.confidence.value if ai.confidence else '-'})"
            )
        else:
            lines.append(f"- {_c(view.ai_reason_text(ai), 300)}")
        lines += ["", for_markdown(ai.rationale or "-", "block", 1200)]
        if ai.key_findings:
            lines += [""] + [
                f"- {_c(k.id, 12)} {_c(k.direction, 20)}"
                f" {_c(k.weight, 12)}: {_c(k.contribution, 200)}"
                for k in ai.key_findings
            ]
        if ai.recommended_actions:
            lines += ["", "**Recommended actions:**", ""] + [
                f"- {_c(a, 200)}" for a in ai.recommended_actions
            ]
        if ai.limitations:
            lines += ["", "**Limitations:**", ""] + [f"- {_c(x, 200)}" for x in ai.limitations]
        return [*lines, ""]

    @staticmethod
    def _coverage(report: Report) -> list[str]:
        s = report.check_stats
        lines = [
            "## Coverage and limitations",
            "",
            f"- Evaluated (passed + hit): {s.evaluated} · not applicable: {s.not_applicable}"
            f" · skipped: {s.skipped_total} · error: {s.error}"
            f" · coverage: {view.coverage_text(report)}",
        ]
        if s.missing_dependencies:
            lines.append(
                "- Missing packages: " + ", ".join(_c(d, 40) for d in s.missing_dependencies)
            )
        problems = view.grouped_problems(report)
        if problems:
            lines += [
                "",
                _row("Check", "Status", "Reason", "Count", "Artifacts", "Detail"),
                _row(*(["---"] * 6)),
            ]
            lines += [
                _row(
                    _c(g.check_id, 12),
                    g.status,
                    g.reason,
                    str(g.count),
                    _c(
                        ", ".join(g.artifact_ids) + (" …" if g.count > len(g.artifact_ids) else ""),
                        120,
                    ),
                    _c(g.detail, 200),
                )
                for g in problems
            ]
        for ev in report.limit_events:
            lines.append(
                f"- Limit: {_c(ev.limit.value, 40)} threshold {ev.threshold},"
                f" observed {ev.observed}"
            )
        return [*lines, ""]


REPORTERS.add("md", MarkdownReporter())
