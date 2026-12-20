"""Single-file HTML report (PRD FR-39, SEC-53, ADR-13, 05_ARCHITECTURE §14.4).

No template engine and no script: the document is built from fixed
malscope markup plus :func:`for_html` (``html.escape`` after visible-escaping
and IOC defang) for every untrusted value. Untrusted values appear only as
element text, never in attributes, URLs, ``<script>`` or ``<style>``. There
are no external resources and no links. A restrictive CSP meta and
``referrer: no-referrer`` are always present.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from typing import Final

from malscope import CATALOG_VERSION
from malscope.core.enums import Severity
from malscope.core.models import Report
from malscope.reporting import view
from malscope.reporting.base import REPORTERS
from malscope.safety.render import for_html, for_name

__all__ = ["CSP", "HtmlReporter"]

CSP: Final = (
    "default-src 'none'; style-src 'unsafe-inline'; img-src 'none'; script-src 'none'; "
    "base-uri 'none'; form-action 'none'"
)
_STYLE: Final = """
:root{--bg:#fff;--fg:#1d1f24;--muted:#5d6370;--line:#d9dce3;--box:#f4f5f8;--crit:#9b1c1c;
--high:#c2410c;--med:#a16207;--low:#0e7490;--info:#6b7280}
@media (prefers-color-scheme:dark){:root{--bg:#15171c;--fg:#e6e8ee;--muted:#9aa1ae;
--line:#2c3039;--box:#1d2027}}
body{background:var(--bg);color:var(--fg);font:15px/1.5 system-ui,sans-serif;margin:0 auto;
max-width:1100px;padding:16px}
h1{font-size:1.4rem}h2{font-size:1.15rem;border-bottom:1px solid var(--line);padding-bottom:4px}
table{border-collapse:collapse;width:100%;margin:8px 0}td,th{border:1px solid var(--line);
padding:4px 6px;text-align:left;vertical-align:top}th{background:var(--box)}
code,pre{font-family:ui-monospace,monospace;font-size:.88rem;overflow-wrap:anywhere;
white-space:pre-wrap}pre{background:var(--box);padding:8px;border-radius:4px}
.sev{font-weight:700}.critical{color:var(--crit)}.high{color:var(--high)}.medium{color:var(--med)}
.low{color:var(--low)}.info{color:var(--info)}.muted{color:var(--muted)}
.ai{border-left:4px solid var(--med);background:var(--box);padding:8px 12px}
.warn{color:var(--high)}
"""


def _e(value: object, max_len: int | None = 2000) -> str:
    return for_html(value, max_len)


def _code(value: object, max_len: int | None = 600) -> str:
    return f"<code>{_e(value, max_len)}</code>"


def _name(value: object, max_len: int | None = 600) -> str:
    """File / artifact names and paths (BUG-13): HTML-escaped, ``name.ext`` not defanged."""
    return f"<code>{for_html(for_name(value, max_len), None, defang_iocs=False)}</code>"


def _table(headers: Sequence[str], rows: Iterable[Sequence[str]]) -> str:
    head = "".join(f"<th>{h}</th>" for h in headers)
    body = "".join("<tr>" + "".join(f"<td>{c}</td>" for c in row) + "</tr>" for row in rows)
    return f"<table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>"


_INTEL_CLASS: Final = {"malicious": "critical", "suspicious": "medium", "clean": "low"}


def _sev(sev: Severity) -> str:
    return f'<span class="sev {sev.value}">{sev.value.upper()}</span>'


class HtmlReporter:
    """Human-readable HTML report (one self-contained file)."""

    name = "html"
    extension = "html"

    def __init__(self, *, min_severity: Severity | None = None) -> None:
        """``min_severity`` filters the displayed findings only (FR-42)."""
        self.min_severity = min_severity

    def render(self, report: Report) -> str:
        """Return the HTML document."""
        parts = [
            "<!doctype html>",
            '<html lang="en"><head><meta charset="utf-8">',
            f'<meta http-equiv="Content-Security-Policy" content="{CSP}">',
            '<meta name="referrer" content="no-referrer">',
            '<meta name="viewport" content="width=device-width,initial-scale=1">',
            f"<title>malscope report</title><style>{_STYLE}</style></head><body>",
            self._bluf(report),
            self._identity(report),
            self._tree(report),
            self._findings(report),
            self._suppressed(report),
            self._attack_iocs(report),
            self._intel(report),
            self._score(report),
            self._coverage(report),
            f'<p class="muted"><em>{_e(view.METHOD_STATEMENT)}</em></p>',
            "</body></html>",
        ]
        return "\n".join(parts) + "\n"

    # ------------------------------------------------------------------ #
    @staticmethod
    def _bluf(report: Report) -> str:
        sc = report.scoring
        items = [
            f"<li><b>Verdict:</b> {_e(view.verdict_text(sc.verdict))} · risk "
            f"<b>{_e(sc.risk_level.value)}</b> · confidence <b>{_e(sc.confidence.value)}</b></li>",
            f"<li><b>Score:</b> {_e(view.score_line(report))}</li>",
            f"<li>{_e(view.headline(report))}</li>",
        ]
        if report.finding_stats.total == 0:
            items.append(
                f"<li>{_e(view.NO_EVIDENCE_TEXT.capitalize())} "
                f"(coverage {_e(view.coverage_text(report))}).</li>"
            )
        items += [f'<li class="warn">⚠ {_e(w)}</li>' for w in view.warnings(report)]
        return (
            f"<h1>malscope report: {_name(report.target.name_display, 255)}</h1>"
            + (f"<p><b>{_e(view.tlp_label(report))}</b></p>" if view.tlp_label(report) else "")
            + f"<h2>Summary (BLUF)</h2><ul>{''.join(items)}</ul>"
        )

    @staticmethod
    def _identity(report: Report) -> str:
        root = report.artifacts[0] if report.artifacts else None
        rows = [
            ("Name", _name(report.target.name_display, 255)),
            ("SHA256", _code(report.target.sha256_before, 64)),
            ("Size", _e(view.human_size(report.target.size))),
            ("Real type", _code(root.real_type.value if root else "?")),
            (
                "Claimed extension",
                _code((root.type_info.claimed_extension if root else None) or "-"),
            ),
            ("Tool / catalog", f"{_e(report.tool.tool_version)} / {_e(CATALOG_VERSION)}"),
            ("Run", f"{_e(report.run_id)} · {_e(report.started_at)}"),
        ]
        return "<h2>Sample identity</h2>" + _table(("Field", "Value"), rows)

    @staticmethod
    def _tree(report: Report) -> str:
        lines, rest = view.tree_lines(report, 200)
        body = "\n".join(
            f"{_e(tl.prefix)}{for_html(for_name(tl.name, 255), None, defang_iocs=False)}  "
            f"[{_e(tl.type_label)}]" + (f"  ({_e(tl.note)})" if tl.note else "")
            for tl in lines
        )
        if rest:
            body += f"\n… (+{rest})"
        return f"<h2>Artifact tree</h2><pre>{body}</pre>"

    def _findings(self, report: Report) -> str:
        items = view.sorted_findings(report, self.min_severity)
        if not items:
            return "<h2>Findings</h2><p>No findings to show.</p>"
        table = _table(
            ("ID", "Severity", "Check", "Title", "Artifact"),
            (
                (
                    _e(f.id),
                    _sev(f.severity),
                    _e(f.check_id),
                    _e(f.title, 200),
                    _name(f.artifact_paths[0] if f.artifact_paths else f.artifact_id, 300),
                )
                for f in items
            ),
        )
        details = []
        for f in items:
            ev_rows = (
                (
                    _e(ev.form.value),
                    _code(ev.value, 600)
                    + (
                        f" → {_e(ref, 200)}"
                        if (ref := view.finding_ref_summary(report, ev))
                        else ""
                    ),
                    _e(ev.kind.value),
                    _e(view.evidence_location_text(ev) or "-", 200),
                )
                for ev in f.evidence
            )
            extra = (
                '<p class="warn">⚠ The evidence contains a prompt-injection pattern'
                " (data only).</p>"
                if f.injection_marker
                else ""
            )
            details.append(
                f"<h3>{_e(f.id)} {_e(f.check_id)} — {_sev(f.severity)}</h3>"
                f"<p><b>{_e(f.title, 200)}</b><br>{_e(f.description, 800)}</p>"
                f"<p><b>Recommendation:</b> {_e(f.recommendation, 800)}</p>"
                f'<p class="muted">confidence {_e(f.confidence.value)}'
                f" · evidence {_e(f.evidence_kind.value)}"
                f" · category {_e(f.score_category.value)} · ATT&amp;CK "
                f"{_e(', '.join(f.attack) or '-')}</p>"
                + (
                    f"<p><b>Severity reason:</b> {_e(f.severity_reason)}</p>"
                    if f.severity_reason
                    else ""
                )
                + (
                    f"<p><b>Base severity rationale:</b> {_e(f.severity_rationale, 600)}</p>"
                    if f.severity_rationale
                    else ""
                )
                + (f"<p><b>FP note:</b> {_e(f.fp_note, 400)}</p>" if f.fp_note else "")
                + (
                    f"<p><b>Score contribution:</b> {_e(contribution, 300)}</p>"
                    if (contribution := view.contribution_text(report, f))
                    else ""
                )
                + extra
                + _table(("Form", "Value", "Evidence kind", "Location"), ev_rows)
            )
        return "<h2>Findings</h2>" + table + "".join(details)

    @staticmethod
    def _suppressed(report: Report) -> str:
        items = view.suppressed_findings(report)
        if not items:
            return ""
        rows = ((_e(f.id), _e(f.check_id), _e(f.title, 200), _e(f.suppressed_by)) for f in items)
        return "<h2>Suppressed findings (not counted or scored)</h2>" + _table(
            ("ID", "Check", "Title", "Suppressed by"), rows
        )

    @staticmethod
    def _attack_iocs(report: Report) -> str:
        attack = view.attack_ids(report)
        a_rows = ((_e(t), _e(", ".join(ids))) for t, ids in attack)
        out = "<h2>ATT&amp;CK techniques</h2>" + (
            _table(("Technique", "Findings"), a_rows) if attack else "<p>-</p>"
        )
        out += "<h2>IOCs (defanged)</h2>"
        if report.iocs:
            out += _table(
                ("Kind", "Value", "Artifact"),
                ((_e(i.kind), _code(i.value, 300), _e(i.artifact_id)) for i in report.iocs),
            )
        else:
            out += "<p>-</p>"
        return out

    @staticmethod
    def _intel(report: Report) -> str:
        summary = view.intel_summary(report)
        if summary is None:
            return ""
        out = f"<h2>Threat intelligence (passive lookups)</h2><p>{_e(summary, 400)}</p>"
        items = view.intel_indicators(report)
        if items:
            out += _table(
                ("Verdict", "Kind", "Indicator", "Why looked up", "Answers"),
                (
                    (
                        f'<span class="sev {_INTEL_CLASS.get(i.verdict.value, "info")}">'
                        f"{_e(view.intel_verdict_text(i.verdict))}</span>",
                        _e(i.kind, 10),
                        _code(i.value, 300),
                        _e(i.reason, 120),
                        "<br>".join(_e(view.intel_result_text(r), 200) for r in i.results) or "-",
                    )
                    for i in items
                ),
            )
            out += '<p class="muted">Provider permalinks are in the JSON report.</p>'
        return out

    @staticmethod
    def _score(report: Report) -> str:
        sc = report.scoring
        det = sc.deterministic
        ai = sc.ai
        floor = ", ".join(sc.floor_reason)
        out = (
            "<h2>Score explanation</h2><ul>"
            f"<li>Final: <b>{sc.final_score}/100</b> (source {_e(sc.final_score_source.value)},"
            f" clamped: {'yes' if sc.clamped else 'no'})</li>"
            f"<li>Deterministic ({_e(det.version)}, calibrated: {det.weights_calibrated}):"
            f" <b>{det.score}/100</b> (raw total {det.raw_total})</li>"
            f"<li>Floor: {sc.floor}{f' ({_e(floor)})' if floor else ''}</li></ul>"
        )
        out += _table(
            ("Category", "Raw", "Cap", "Result"),
            (
                (_e(c.category.value), f"{c.raw:g}", f"[{c.cap_min}, {c.cap_max}]", f"{c.capped:g}")
                for c in det.categories
            ),
        )
        out += _table(
            (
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
            (
                (
                    _e(r.finding_id),
                    _e(r.check_id),
                    _e(r.category.value),
                    f"{r.base:g}",
                    _e(r.base_source),
                    _e(r.evidence_kind.value),
                    f"{r.factor:g}",
                    f"{r.points:g}",
                    _e(r.note or ""),
                )
                for r in det.contributions
            ),
        )
        if sc.policy_applied:
            out += (
                "<p><b>Policy rules applied:</b></p><ul>"
                + "".join(
                    f"<li>{_e(p.code)}: {p.before} → {p.after} ({_e(p.reason)})</li>"
                    for p in sc.policy_applied
                )
                + "</ul>"
            )
        status = (
            f"AI score: <b>{ai.score}/100</b> ({_e(ai.verdict.value if ai.verdict else '-')},"
            f" {_e(ai.confidence.value if ai.confidence else '-')})"
            if view.ai_used(ai)
            else _e(view.ai_reason_text(ai))
        )
        meta = (
            f"status {_e(ai.status.value)} · provider"
            f" {_e(ai.provider)} · model {_e(ai.model)} · prompt "
            f"{_e(ai.prompt_version)} · attempts {ai.attempts} · {ai.latency_ms} ms · token "
            f"{ai.usage.input_tokens}/{ai.usage.output_tokens} · payload {ai.payload_bytes} B "
            f"({_e(ai.payload_sha256 or '-')})"
        )
        kf = "".join(
            f"<li>{_e(k.id)} {_e(k.direction)} {_e(k.weight)}: {_e(k.contribution, 300)}</li>"
            for k in ai.key_findings
        )
        actions = "".join(f"<li>{_e(a, 300)}</li>" for a in ai.recommended_actions)
        limits = "".join(f"<li>{_e(x, 300)}</li>" for x in ai.limitations)
        out += (
            f'<div class="ai"><h3>{_e(view.AI_DISCLAIMER)}</h3><p class="muted">{meta}</p>'
            f"<p>{status}</p><pre>{_e(ai.rationale or '-', 1200)}</pre>"
            + (f"<ul>{kf}</ul>" if kf else "")
            + (f"<p><b>Recommended actions:</b></p><ul>{actions}</ul>" if actions else "")
            + (f"<p><b>Limitations:</b></p><ul>{limits}</ul>" if limits else "")
            + "</div>"
        )
        return out

    @staticmethod
    def _coverage(report: Report) -> str:
        s = report.check_stats
        out = (
            "<h2>Coverage and limitations</h2>"
            f"<p>Evaluated (passed + hit): {s.evaluated} · not applicable {s.not_applicable}"
            f" · skipped {s.skipped_total} · error {s.error}"
            f" · coverage {_e(view.coverage_text(report))}</p>"
        )
        if s.missing_dependencies:
            out += f"<p>Missing packages: {_e(', '.join(s.missing_dependencies))}</p>"
        problems = view.grouped_problems(report)
        if problems:
            out += _table(
                ("Check", "Status", "Reason", "Count", "Artifacts", "Detail"),
                (
                    (
                        _e(g.check_id),
                        _e(g.status),
                        _e(g.reason),
                        str(g.count),
                        _e(", ".join(g.artifact_ids), 200),
                        _e(g.detail, 300),
                    )
                    for g in problems
                ),
            )
        if report.limit_events:
            out += (
                "<ul>"
                + "".join(
                    f"<li>Limit {_e(ev.limit.value)}: threshold"
                    f" {ev.threshold}, observed {ev.observed}</li>"
                    for ev in report.limit_events
                )
                + "</ul>"
            )
        return out


REPORTERS.add("html", HtmlReporter())
