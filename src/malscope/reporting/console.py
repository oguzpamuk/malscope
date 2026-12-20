"""Console summary (PRD FR-37, §7 draft; 05_ARCHITECTURE §14.2; SEC-51).

No ``rich``: plain text, ANSI colour only on malscope's own fixed labels and
only when ``color=True`` (TTY and no ``--no-color``; decided by the CLI).
Every sample- or LLM-derived string goes through :func:`for_terminal`
(ESC/CSI/OSC/BEL/CR/BS/DEL/bidi/zero-width escaped, IOCs defanged), whether
colour is on or not.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Final

from malscope import CATALOG_VERSION
from malscope.core.enums import IntelVerdict, Severity
from malscope.core.models import Report
from malscope.reporting import view
from malscope.reporting.base import REPORTERS
from malscope.safety.render import for_name, for_terminal

__all__ = ["ConsoleReporter", "render_batch_summary"]

_RESET: Final = "\x1b[0m"
_SEV_COLOR: Final = {
    Severity.CRITICAL: "\x1b[1;31m",
    Severity.HIGH: "\x1b[31m",
    Severity.MEDIUM: "\x1b[33m",
    Severity.LOW: "\x1b[36m",
    Severity.INFO: "\x1b[2m",
}
_BOLD: Final = "\x1b[1m"
_LABEL_W: Final = 11


def _t(value: object, max_len: int | None = 200) -> str:
    return for_terminal(value, max_len)


def _n(value: object, max_len: int | None = 200) -> str:
    """Artifact / file names and paths (BUG-13).

    Escaped, URLs/IPs/e-mail defanged, but ``Module1.vba`` is a name, not a domain.
    """
    return for_name(value, max_len)


class ConsoleReporter:
    """Human-readable terminal summary."""

    name = "console"
    extension = "txt"

    def __init__(
        self,
        *,
        color: bool = False,
        min_severity: Severity | None = None,
        max_rows: int | None = 10,
        details: bool = False,
        report_paths: Sequence[str] = (),
    ) -> None:
        """Create a reporter.

        Args:
            color: Use ANSI colours for malscope's own labels.
            min_severity: Display filter (counts and scores unchanged, FR-42).
            max_rows: Findings shown in the table (``None`` = all).
            details: Also show the deterministic contribution table.
            report_paths: Paths of written reports (shown at the end; user-given).
        """
        self.color = color
        self.min_severity = min_severity
        self.max_rows = max_rows
        self.details = details
        self.report_paths = tuple(report_paths)

    def _c(self, code: str, text: str) -> str:
        return f"{code}{text}{_RESET}" if self.color else text

    def _label(self, label: str) -> str:
        return self._c(_BOLD, label.ljust(_LABEL_W)) + ": "

    def render(self, report: Report) -> str:
        """Return the console summary for one root."""
        lines: list[str] = []
        lines += self._header(report)
        lines += self._tree(report)
        lines += self._checks(report)
        lines += self._findings(report)
        lines += self._score(report)
        if self.details:
            lines += self._contributions(report)
        lines += self._intel(report)
        lines += self._warnings(report)
        if self.report_paths:
            lines.append(self._label("Reports") + " · ".join(_n(p, 300) for p in self.report_paths))
        return "\n".join(lines) + "\n"

    # ------------------------------------------------------------------ #
    def _header(self, report: Report) -> list[str]:
        root = report.artifacts[0] if report.artifacts else None
        claimed = root.type_info.claimed_extension if root else None
        real = root.real_type.value if root else "?"
        lines = [
            f"malscope {_t(report.tool.tool_version, 40)} · catalog {_t(CATALOG_VERSION, 20)} · "
            f"run {_t(report.run_id, 40)}  ({view.METHOD_STATEMENT})"
            + (f"  [{view.tlp_label(report)}]" if view.tlp_label(report) else ""),
            "",
            self._label("Target") + _n(report.target.name_display, 255),
            self._label("SHA256") + _t(report.target.sha256_before, 64),
            self._label("Real type")
            + f"{_t(real, 40)} (claimed: {_t(claimed or '-', 40)})   "
            + f"Size: {view.human_size(report.target.size)}",
            "",
            self._label("Summary") + _t(view.headline(report), None),
            "",
        ]
        return lines

    def _tree(self, report: Report) -> list[str]:
        depth = max((a.depth for a in report.artifacts), default=0)
        lines = [self._label("Artifacts") + f"{len(report.artifacts)}  (depth {depth})"]
        tree, rest = view.tree_lines(report, 30)
        for tl in tree:
            note = f"  ({_t(tl.note, 60)})" if tl.note else ""
            lines.append(f"  {tl.prefix}{_n(tl.name, 80)}  [{_t(tl.type_label, 30)}]{note}")
        if rest:
            lines.append(f"  … (+{rest} nodes; full tree in the JSON/MD report)")
        lines.append("")
        return lines

    def _checks(self, report: Report) -> list[str]:
        s = report.check_stats
        reasons = ", ".join(f"{_t(k, 40)} {v}" for k, v in sorted(s.skipped_by_reason.items()))
        deps = (
            f": {', '.join(_t(d, 40) for d in s.missing_dependencies)}"
            if s.missing_dependencies
            else ""
        )
        pad = " " * (_LABEL_W + 2)
        return [
            self._label("Checks") + f"{s.evaluated} evaluated  (passed {s.passed} · hit {s.hit})",
            f"{pad}not applicable {s.not_applicable} · skipped {s.skipped_total}"
            + (f" ({reasons}{deps})" if reasons else "")
            + f" · error {s.error}",
            f"{pad}Coverage: {view.coverage_text(report)}",
            "",
        ]

    def _sev(self, sev: Severity) -> str:
        return self._c(_SEV_COLOR[sev], sev.value.upper().ljust(8))

    def _findings(self, report: Report) -> list[str]:
        fs = report.finding_stats
        sup = f"  (excluding {fs.suppressed} suppressed)" if fs.suppressed else ""
        lines = [
            self._label("Findings")
            + f"{fs.total}  →  {view.severity_counts_text(report, ' · ')}{sup}"
        ]
        items = view.sorted_findings(report, self.min_severity)
        if not items:
            if fs.total == 0:
                lines.append(
                    f"  {view.NO_EVIDENCE_TEXT.capitalize()}"
                    f" (coverage {view.coverage_text(report)})."
                )
            lines.append("")
            return lines
        shown = items if self.max_rows is None else items[: self.max_rows]
        lines.append("")
        lines.append(f"  {'ID':<8}{'SEV':<9} {'CHECK':<9}{'ARTIFACT':<28}FINDING")
        for f in shown:
            path = f.artifact_paths[0] if f.artifact_paths else f.artifact_id
            art = path.split(" > ")[-1]
            if len(art) > 26:
                art = "…" + art[-25:]
            lines.append(
                f"  {_t(f.id, 10):<8}{self._sev(f.severity)} {_t(f.check_id, 9):<9}"
                f"{_n(art, 26):<28}{_t(f.title, 120)}"
            )
        if len(items) > len(shown):
            lines.append(
                f"  … (+{len(items) - len(shown)} findings; full list in the JSON/MD/HTML report)"
            )
        lines.append("")
        return lines

    def _score(self, report: Report) -> list[str]:
        sc = report.scoring
        ai = sc.ai
        pad = " " * (_LABEL_W + 2)
        lines = [
            self._label("Score") + _t(view.score_line(report), None),
            self._label("Verdict")
            + (
                f"{view.verdict_text(sc.verdict)} · risk"
                f" {sc.risk_level.value} · confidence {sc.confidence.value}"
            ),
        ]
        if view.ai_used(ai):
            lines.append(self._c(_BOLD, view.AI_DISCLAIMER) + ":")
            lines.append(f"{pad}{_t(ai.rationale or '-', 1200)}")
            if ai.key_findings:
                kf = ", ".join(
                    f"{_t(k.id, 12)} ({_t(k.direction, 16)}, {_t(k.weight, 10)})"
                    for k in ai.key_findings
                )
                lines.append(self._label("Key") + kf)
        else:
            lines.append(self._label("Rationale") + _t(ai.rationale or "-", 600))
        if ai.recommended_actions:
            lines.append(
                self._label("Actions") + "; ".join(_t(a, 200) for a in ai.recommended_actions)
            )
        if ai.limitations:
            lines.append(self._label("Limitations") + "; ".join(_t(x, 200) for x in ai.limitations))
        lines.append("")
        return lines

    def _contributions(self, report: Report) -> list[str]:
        det = report.scoring.deterministic
        lines = [
            self._label("Breakdown")
            + f"deterministic {det.version} (calibrated: {det.weights_calibrated})"
        ]
        for c in det.categories:
            lines.append(
                f"    {c.category.value:<11} {c.raw:g} → {c.capped:g}  [{c.cap_min}, {c.cap_max}]"
            )
        for r in det.contributions:
            note = f"  ({_t(r.note, 80)})" if r.note else ""
            lines.append(
                f"    {_t(r.finding_id, 10)} {_t(r.check_id, 9)} {r.category.value:<10} "
                f"{r.base:g} [{_t(r.base_source, 20)}] x {r.factor:g} = {r.points:g}{note}"
            )
        if det.floor:
            lines.append(
                f"    floor {det.floor} ({', '.join(_t(i, 10) for i in det.floor_reason)})"
            )
        for p in report.scoring.policy_applied:
            lines.append(
                f"    policy {_t(p.code, 40)}: {p.before} → {p.after} ({_t(p.reason, 120)})"
            )
        lines.append("")
        return lines

    def _intel(self, report: Report) -> list[str]:
        summary = view.intel_summary(report)
        if summary is None:
            return []
        lines = [self._label("Intel") + _t(summary, 400)]
        colors = {
            IntelVerdict.MALICIOUS: _SEV_COLOR[Severity.CRITICAL],
            IntelVerdict.SUSPICIOUS: _SEV_COLOR[Severity.MEDIUM],
        }
        pad = " " * 14
        for ind in view.intel_indicators(report):
            verdict = view.intel_verdict_text(ind.verdict).upper().ljust(11)
            code = colors.get(ind.verdict, _SEV_COLOR[Severity.INFO])
            lines.append(
                f"  {self._c(code, verdict)} {_t(ind.kind, 8):<7}{_t(ind.value, 200)}"
                f"  ({_t(ind.reason, 80)})"
            )
            answers = " · ".join(_t(view.intel_result_text(r), 160) for r in ind.results)
            lines.append(f"{pad}{answers or '-'}")
        lines.append("")
        return lines

    def _warnings(self, report: Report) -> list[str]:
        items = view.warnings(report)
        if not items:
            return []
        lines = [
            self._c(_SEV_COLOR[Severity.MEDIUM], "Warnings".ljust(_LABEL_W))
            + ": "
            + _t(items[0], 400)
        ]
        pad = " " * (_LABEL_W + 2)
        lines += [f"{pad}{_t(w, 400)}" for w in items[1:]]
        lines.append("")
        return lines


def render_batch_summary(
    reports: Sequence[Report], *, failed: Sequence[str] = (), warnings: Sequence[str] = ()
) -> str:
    """Directory-scan table (FR-41): file, type, findings, final score; score descending.

    ``warnings`` (skipped paths, duplicates, ``--max-files`` cut; FR-01/FR-05)
    are listed below the totals line.
    """
    rows = sorted(reports, key=lambda r: (-r.scoring.final_score, r.target.sha256_before))
    lines = ["", f"{'FINAL':>5}  {'VERDICT':<18} {'TYPE':<12} {'FIND.':>5}  FILE"]
    for r in rows:
        root = r.artifacts[0].real_type.value if r.artifacts else "?"
        lines.append(
            f"{r.scoring.final_score:>5}  {r.scoring.verdict.value:<18} {_t(root, 12):<12} "
            f"{r.finding_stats.total:>5}  {_n(r.target.name_display, 120)}"
        )
    for name in failed:
        lines.append(f"{'-':>5}  {'not analysed':<18} {'-':<12} {'-':>5}  {_n(name, 120)}")
    lines.append(f"{len(reports)} files analysed, {len(failed)} failed.")
    lines += [f"Warning: {for_name(w, 300)}" for w in warnings]
    return "\n".join(lines) + "\n"


REPORTERS.add("console", ConsoleReporter())
