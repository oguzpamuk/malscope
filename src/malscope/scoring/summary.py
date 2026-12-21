"""Finding summary builder: the ONLY data that reaches an LLM (AIS §3, NFR-04, SEC-61).

The payload is built from an explicit allow-list of fields; nothing is copied
"wholesale" from the report. Bytes, hex previews, ``bytes``-form evidence,
full string dumps and filesystem paths of the analyst never enter it.

Budget (AIS §3.5): the serialised summary is at most ``max_payload_bytes``
(default 32 768; ``ensure_ascii`` makes bytes == characters). The limit is
enforced by measuring. Prioritisation is stable and deterministic:

1. mandatory set = counted criticals + floor reasons + injection-marked
   findings; never dropped (only their evidence is shrunk: 128 chars ->
   1 item -> kind only);
2. the rest sorted by ``(severity, confidence, evidence rank) desc, id asc``
   and interleaved round-robin across score categories;
3. capped at ``max_findings_sent``; if over budget, lowest severities are
   dropped first (info -> low -> medium -> high);
4. omissions are reported in ``omitted`` so the model can state them.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections import Counter, defaultdict
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Final

from malscope.config.schema import AIConfig
from malscope.core.enums import EvidenceForm, ScoreCategory, Severity
from malscope.core.models import Artifact, Finding, ScoreResult
from malscope.scoring.api import ScoringInput
from malscope.scoring.injection import InjectionReport
from malscope.scoring.redact import Redactor

__all__ = [
    "FINDING_SUMMARY_SCHEMA",
    "SUMMARY_SCHEMA_ID",
    "FindingSummaryBuilder",
    "SummaryResult",
    "canonical_json",
    "priority_key",
]

SUMMARY_SCHEMA_ID: Final = "malscope.finding_summary/1"
MAX_EVIDENCE_ITEMS_SENT: Final = 3
MAX_TREE_NODES: Final = 50
_SHRINK_LEVELS: Final = (None, 128, "one", "kind")
#: A finding reference the pipeline wrote (sent as trusted ``ref``).
_REF_RE: Final = re.compile(r"F-\d{4,6}")


def canonical_json(obj: Any) -> str:
    """Serialise exactly as the payload is sent (AIS §3.4 step 13)."""
    return json.dumps(obj, ensure_ascii=True, sort_keys=True, separators=(",", ":"))


def priority_key(f: Finding) -> tuple[int, int, int, str]:
    """Sort key: severity desc, confidence desc, evidence rank desc, id asc."""
    return (-f.severity.rank, -f.confidence.rank, -f.evidence_kind.rank, f.id)


@dataclass(frozen=True, slots=True)
class SummaryResult:
    """Built payload plus the metadata written to ``AIScoreResult``."""

    payload: Mapping[str, Any]
    summary_json: str
    sha256: str
    size_bytes: int
    sent_ids: tuple[str, ...]
    omitted_count: int
    omitted_by_severity: Mapping[str, int]
    redactions: Mapping[str, int]
    leaks: tuple[str, ...] = ()
    over_budget: bool = False
    flags: tuple[str, ...] = field(default=())


def _drop_unsent_refs(entry: dict[str, Any], sent: set[str]) -> dict[str, Any]:
    """Keep a ``finding_ref`` id only when that finding is in the payload."""
    evidence = entry.get("evidence") or []
    if not any(e.get("ref") and e["ref"] not in sent for e in evidence):
        return entry
    fixed = [{"kind": e["kind"]} if e.get("ref") and e["ref"] not in sent else e for e in evidence]
    return {**entry, "evidence": fixed}


def _trim(value: str, limit: int) -> tuple[str, bool]:
    if len(value) <= limit:
        return value, False
    if limit <= 1:
        return "…", True
    keep = limit - 1
    head = keep // 2 + keep % 2
    tail = keep // 2
    return value[:head] + "…" + (value[-tail:] if tail else ""), True


class FindingSummaryBuilder:
    """Builds the redacted, budgeted ``malscope.finding_summary/1`` document."""

    def __init__(self, ai: AIConfig, redactor: Redactor) -> None:
        """Create a builder bound to AI settings and a (fresh) redactor."""
        self.ai = ai
        self.redactor = redactor
        self._cache: dict[str, str] = {}

    def _r(self, value: str) -> str:
        """Redact once per distinct string (keeps the redaction counters exact)."""
        out = self._cache.get(value)
        if out is None:
            out = self.redactor.redact(value)
            self._cache[value] = out
        return out

    # ------------------------------------------------------------------ #
    def _evidence(self, f: Finding, level: object) -> tuple[list[dict[str, str]], bool]:
        items = [e for e in f.evidence if e.form is not EvidenceForm.BYTES]
        truncated = f.evidence_truncated or len(items) < len(f.evidence)
        max_items = 1 if level in ("one", "kind") else MAX_EVIDENCE_ITEMS_SENT
        if len(items) > max_items:
            truncated = True
        budget = 128 if level == 128 else self.ai.max_evidence_chars_per_finding
        out: list[dict[str, str]] = []
        for ev in items[:max_items]:
            if level == "kind":
                out.append({"kind": ev.form.value})
                truncated = truncated or bool(ev.value)
                continue
            if budget < 8:
                truncated = True
                break
            value, cut = _trim(self._r(ev.value), budget)
            budget -= len(value)
            truncated = truncated or cut or ev.truncated
            if ev.form is EvidenceForm.FINDING_REF and _REF_RE.fullmatch(ev.value):
                out.append({"kind": ev.form.value, "ref": ev.value})  # pipeline-authored id
                continue
            out.append({"kind": ev.form.value, "untrusted": value})
        return out, truncated

    def _entry(self, f: Finding, level: object, injection_ids: frozenset[str]) -> dict[str, Any]:
        evidence, truncated = self._evidence(f, level)
        entry: dict[str, Any] = {
            "id": f.id,
            "check_id": f.check_id,
            "title": f.title,
            "severity": f.severity.value,
            "severity_base": f.severity_base.value,
            "confidence": f.confidence.value,
            "score_category": f.score_category.value,
            "evidence_type": f.evidence_kind.value,
            "attack": list(f.attack),
            "artifact_path": self._r(f.artifact_paths[0]) if f.artifact_paths else "",
            "evidence": evidence,
            "evidence_truncated": truncated,
        }
        if f.severity_reason:
            entry["escalation_reason"] = self._r(f.severity_reason)
        if f.id in injection_ids:
            entry["injection_marker"] = True
        return entry

    def _tree(self, inp: ScoringInput, finding_artifacts: set[str], minimal: bool) -> list[Any]:
        arts: dict[str, Artifact] = {a.id: a for a in inp.artifacts}
        nodes = list(inp.tree)
        if minimal:
            nodes = [n for n in nodes if n.depth == 0]
        elif len(nodes) > MAX_TREE_NODES:
            by_id = {n.node_id: n for n in nodes}
            keep: set[str] = set()
            for n in nodes:
                if n.artifact_id in finding_artifacts:
                    cur: Any = n
                    while cur is not None and cur.node_id not in keep:
                        keep.add(cur.node_id)
                        cur = by_id.get(cur.parent_node_id) if cur.parent_node_id else None
            nodes = [n for n in nodes if n.node_id in keep][:MAX_TREE_NODES]
        out: list[Any] = []
        for n in nodes:
            art = arts.get(n.artifact_id)
            out.append(
                {
                    "path": self._r(n.path),
                    "type": art.real_type.value if art else "unknown",
                    "depth": n.depth,
                }
            )
        collapsed = len(inp.tree) - len(nodes)
        if collapsed > 0:
            out.append({"collapsed": collapsed})
        return out

    def _sample(self, inp: ScoringInput) -> dict[str, Any]:
        root = inp.root
        sample: dict[str, Any] = {
            "real_type": root.real_type.value,
            "subtype": root.type_info.subtype,
            "claimed_extension": root.type_info.claimed_extension,
            "size_bytes": root.size,
            "file_name_masked": self._r(root.name_display),
        }
        if self.ai.send_hashes:
            sample["sha256"] = root.sha256
        return sample

    def _stats(self, inp: ScoringInput) -> dict[str, Any]:
        s = inp.check_stats
        return {
            "evaluated": s.evaluated,
            "passed": s.passed,
            "hit": s.hit,
            "not_applicable": s.not_applicable,
            "skipped": s.skipped_total,
            "error": s.error,
            "skipped_by_reason": dict(sorted(s.skipped_by_reason.items())),
            "missing_dependencies": list(s.missing_dependencies),
            "coverage_ratio": round(s.coverage_ratio, 3),
            "analysis_incomplete": inp.analysis_incomplete,
            "incomplete_reasons": [self._r(r) for r in inp.incomplete_reasons],
        }

    @staticmethod
    def _deterministic(det: ScoreResult) -> dict[str, Any]:
        return {
            "score": det.score,
            "floor": det.floor,
            "floor_reason": list(det.floor_reason),
            "categories": [
                {
                    "category": c.category.value,
                    "raw": c.raw,
                    "cap": [c.cap_min, c.cap_max],
                    "capped": c.capped,
                }
                for c in det.categories
            ],
        }

    # ------------------------------------------------------------------ #
    @staticmethod
    def _order(rest: Sequence[Finding]) -> list[Finding]:
        """Round-robin across score categories, each queue in priority order."""
        queues: dict[ScoreCategory, list[Finding]] = defaultdict(list)
        for f in sorted(rest, key=priority_key):
            queues[f.score_category].append(f)
        cats = [c for c in ScoreCategory if queues.get(c)]
        heads = dict.fromkeys(cats, 0)
        out: list[Finding] = []
        while cats:
            # Within one round, take the category heads in priority order.
            round_items = sorted(
                ((queues[c][heads[c]], c) for c in cats), key=lambda t: priority_key(t[0])
            )
            for item, cat in round_items:
                out.append(item)
                heads[cat] += 1
            cats = [c for c in cats if heads[c] < len(queues[c])]
        return out

    def build(
        self,
        inp: ScoringInput,
        det: ScoreResult,
        injection: InjectionReport,
    ) -> SummaryResult:
        """Build and measure the payload. Never raises for size problems."""
        counted = [f for f in inp.findings if f.counts]
        # check hits that did not become a counted finding (merged or suppressed)
        suppressed = max(0, inp.check_stats.hit - len(counted))
        inj_ids = frozenset(injection.finding_ids)
        mandatory_ids = (
            {f.id for f in counted if f.severity is Severity.CRITICAL}
            | set(det.floor_reason)
            | inj_ids
        )
        mandatory = sorted((f for f in counted if f.id in mandatory_ids), key=priority_key)
        rest = self._order([f for f in counted if f.id not in mandatory_ids])
        room = max(self.ai.max_findings_sent - len(mandatory), 0)
        optional = rest[:room]
        finding_artifacts = {f.artifact_id for f in counted}
        budget = self.ai.max_payload_bytes
        flags: list[str] = []

        base: dict[str, Any] = {
            "schema": SUMMARY_SCHEMA_ID,
            "sample": self._sample(inp),
            "artifact_tree": self._tree(inp, finding_artifacts, minimal=False),
            "check_stats": self._stats(inp),
            "injection_markers": {
                "detected": injection.detected,
                "finding_ids": sorted(inj_ids),
                "patterns": list(injection.patterns),
            },
        }
        if self.ai.share_deterministic:
            base["deterministic"] = self._deterministic(det)

        level_idx = 0
        entries_m = [self._entry(f, None, inj_ids) for f in mandatory]
        entries_o = [(f, self._entry(f, None, inj_ids)) for f in optional]

        def assemble() -> tuple[dict[str, Any], str]:
            kept = {f.id for f, _ in entries_o}
            omitted = [f for f in counted if f.id not in kept and f.id not in mandatory_ids]
            doc = dict(base)
            findings = entries_m + [e for _, e in entries_o]
            sent = {e["id"] for e in findings}
            doc["findings"] = [_drop_unsent_refs(e, sent) for e in findings]
            doc["omitted"] = {
                "count": len(omitted),
                "by_severity": dict(sorted(Counter(f.severity.value for f in omitted).items())),
                # merged into / suppressed by other findings: counted in check_stats.hit
                "suppressed": suppressed,
            }
            return doc, canonical_json(doc)

        doc, text = assemble()
        # 1) drop optional findings, lowest severity first, last-in-order first.
        if len(text) > budget and entries_o:
            removal = sorted(
                range(len(entries_o)), key=lambda i: (entries_o[i][0].severity.rank, -i)
            )
            sizes = {i: len(canonical_json(entries_o[i][1])) + 1 for i in removal}
            excess = len(text) - budget
            drop: set[int] = set()
            for i in removal:
                if excess <= 0:
                    break
                drop.add(i)
                excess -= sizes[i]
            entries_o = [e for i, e in enumerate(entries_o) if i not in drop]
            doc, text = assemble()
            while len(text) > budget and entries_o:
                worst = min(
                    range(len(entries_o)), key=lambda i: (entries_o[i][0].severity.rank, -i)
                )
                entries_o.pop(worst)
                doc, text = assemble()
            flags.append("findings_omitted_for_budget")
        # 2) shrink mandatory evidence, then 3) collapse the tree.
        while len(text) > budget and level_idx + 1 < len(_SHRINK_LEVELS):
            level_idx += 1
            entries_m = [self._entry(f, _SHRINK_LEVELS[level_idx], inj_ids) for f in mandatory]
            doc, text = assemble()
            flags.append(f"evidence_shrunk:{_SHRINK_LEVELS[level_idx]}")
        if len(text) > budget:
            base["artifact_tree"] = self._tree(inp, finding_artifacts, minimal=True)
            doc, text = assemble()
            flags.append("tree_collapsed")

        strings = list(_strings(doc))
        kept_ids = tuple(e["id"] for e in doc["findings"])
        return SummaryResult(
            payload=doc,
            summary_json=text,
            sha256=hashlib.sha256(text.encode("ascii")).hexdigest(),
            size_bytes=len(text),
            sent_ids=kept_ids,
            omitted_count=doc["omitted"]["count"],
            omitted_by_severity=doc["omitted"]["by_severity"],
            redactions=self.redactor.snapshot(),
            leaks=self.redactor.leak_check(strings, text),
            over_budget=len(text) > budget,
            flags=tuple(flags),
        )


def _strings(obj: Any) -> Iterable[str]:
    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, Mapping):
        for v in obj.values():
            yield from _strings(v)
    elif isinstance(obj, list | tuple):
        for v in obj:
            yield from _strings(v)


#: JSON Schema of the payload (documentation + tests; ``docs/schema/finding_summary.schema.json``).
FINDING_SUMMARY_SCHEMA: Final[dict[str, Any]] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "$id": "https://malscope.invalid/schema/finding_summary-1.json",
    "title": SUMMARY_SCHEMA_ID,
    "type": "object",
    "additionalProperties": False,
    "required": [
        "schema",
        "sample",
        "artifact_tree",
        "check_stats",
        "findings",
        "omitted",
        "injection_markers",
    ],
    "properties": {
        "schema": {"const": SUMMARY_SCHEMA_ID},
        "sample": {
            "type": "object",
            "additionalProperties": False,
            "required": ["real_type", "size_bytes", "file_name_masked"],
            "properties": {
                "real_type": {"type": "string"},
                "subtype": {"type": ["string", "null"]},
                "claimed_extension": {"type": ["string", "null"]},
                "size_bytes": {"type": "integer"},
                "sha256": {"type": "string"},
                "file_name_masked": {"type": "string"},
            },
        },
        "artifact_tree": {
            "type": "array",
            "items": {
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "path": {"type": "string"},
                    "type": {"type": "string"},
                    "depth": {"type": "integer"},
                    "collapsed": {"type": "integer"},
                },
            },
        },
        "check_stats": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "evaluated": {"type": "integer"},
                "passed": {"type": "integer"},
                "hit": {"type": "integer"},
                "not_applicable": {"type": "integer"},
                "skipped": {"type": "integer"},
                "error": {"type": "integer"},
                "skipped_by_reason": {"type": "object"},
                "missing_dependencies": {"type": "array", "items": {"type": "string"}},
                "coverage_ratio": {"type": "number"},
                "analysis_incomplete": {"type": "boolean"},
                "incomplete_reasons": {"type": "array", "items": {"type": "string"}},
            },
        },
        "deterministic": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "score": {"type": "integer"},
                "floor": {"type": "integer"},
                "floor_reason": {"type": "array", "items": {"type": "string"}},
                "categories": {"type": "array", "items": {"type": "object"}},
            },
        },
        "findings": {
            "type": "array",
            "items": {
                "type": "object",
                "additionalProperties": False,
                "required": [
                    "id",
                    "check_id",
                    "title",
                    "severity",
                    "confidence",
                    "score_category",
                    "evidence_type",
                    "evidence",
                    "evidence_truncated",
                ],
                "properties": {
                    "id": {"type": "string"},
                    "check_id": {"type": "string"},
                    "title": {"type": "string"},
                    "severity": {"enum": [s.value for s in Severity]},
                    "severity_base": {"enum": [s.value for s in Severity]},
                    "escalation_reason": {"type": "string"},
                    "confidence": {"type": "string"},
                    "score_category": {"enum": [c.value for c in ScoreCategory]},
                    "evidence_type": {"type": "string"},
                    "attack": {"type": "array", "items": {"type": "string"}},
                    "artifact_path": {"type": "string"},
                    "evidence": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "additionalProperties": False,
                            "required": ["kind"],
                            "properties": {
                                "kind": {"type": "string"},
                                "untrusted": {"type": "string"},
                                "ref": {"type": "string"},
                            },
                        },
                    },
                    "evidence_truncated": {"type": "boolean"},
                    "injection_marker": {"type": "boolean"},
                },
            },
        },
        "omitted": {
            "type": "object",
            "additionalProperties": False,
            "required": ["count", "by_severity", "suppressed"],
            "properties": {
                "count": {"type": "integer"},
                "by_severity": {"type": "object"},
                "suppressed": {"type": "integer"},
            },
        },
        "injection_markers": {
            "type": "object",
            "additionalProperties": False,
            "required": ["detected", "finding_ids", "patterns"],
            "properties": {
                "detected": {"type": "boolean"},
                "finding_ids": {"type": "array", "items": {"type": "string"}},
                "patterns": {"type": "array", "items": {"type": "string"}},
            },
        },
    },
}
