"""Aggregate stage (orchestrator side; 05_ARCHITECTURE 10, ADR-02/16, catalog 5).

A1  collect worker output (validated against the HELLO catalog)
A2  synthesise missing ``(check, artifact)`` pairs (I-5)
A3  merge drafts per ``(check_id, artifact)`` into one finding with deduplicated evidence
A4  suppression: ``S.suppresses ∋ X`` removes X's evidence values shared with S on the
    same artifact; X with no evidence left gets ``suppressed_by = S`` (single pass)
A4b member echo: evidence a container shares with the same check on a descendant
    is removed from the container (the member owns the observation)
A5  correlation (CMB) on the post-suppression findings
A6  ids ``F-0001…`` by ``(artifact.depth, artifact.id, check_id)``; ``finding_ref``
    values ``<check>@<artifact>`` rewritten to finding ids
A7  build :class:`Finding` objects from :class:`CheckMeta` + merged drafts
A8  IOCs; A9 statistics (counting invariant); A10 ``analysis_incomplete`` (SEC-17)

Everything here only sees JSON-decoded models; worker output is untrusted
(TB2), so unknown or duplicate records are dropped with a warning instead
of crashing.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field, replace
from typing import Any, Final

from malscope.core.check import CheckMeta, RegisteredCheck
from malscope.core.context import ProvisionalFinding, ScanSettings
from malscope.core.deps import OPTIONAL_PACKAGES
from malscope.core.enums import (
    CheckStatus,
    EvidenceForm,
    EvidenceKind,
    FindingConfidence,
    LimitName,
    Severity,
    SkipReason,
)
from malscope.core.ids import finding_id
from malscope.core.models import (
    IOC,
    MAX_EVIDENCE_ITEMS,
    Artifact,
    ArtifactNode,
    CheckResult,
    Evidence,
    Finding,
    FindingDraft,
    FindingStats,
    LimitEvent,
    ScanStats,
)
from malscope.pipeline.correlate import run_correlation
from malscope.pipeline.iocs import collect_iocs
from malscope.pipeline.outcomes import limit_event_for
from malscope.pipeline.stats import compute_finding_stats, compute_scan_stats
from malscope.safety.limits import Limits
from malscope.worker.protocol import ArtifactDone, DraftRecord

__all__ = ["AggregateInput", "AggregateResult", "aggregate", "normalize_value"]

_SEP: Final = " "
#: Catalog check that carries the parser-exhaustion finding (SECBUG-02).
EXHAUSTION_CHECK: Final = "GEN-022"


@dataclass(frozen=True, slots=True)
class AggregateInput:
    """Inputs of :func:`aggregate`.

    Attributes:
        catalog: Artifact-check metadata from the worker HELLO.
        correlation_checks: CMB checks (orchestrator registry).
        artifacts: Discovered artifacts by id.
        nodes: Tree nodes by id.
        done: ``ARTIFACT_DONE`` payloads by artifact id.
        settings: Check-visible settings (CMB context, IOC allowlist).
        limits: Effective limits.
        is_enabled: ``--enable/--disable`` predicate (CMB checks).
        severity_overrides: ``[checks.severity]`` (absolute override, FR-45).
        missing_reason: Skip reason for synthesised pairs.
        extra_incomplete_reasons: Reasons from the supervisor.
        extra_warnings: Warnings from the supervisor.
        exhausted: Artifacts whose analysis was killed (watchdog, worker fatal or
            crash, root deadline): artifact id -> ``"<reason>:<phase>"``. Each
            becomes a counted anti-evasion finding (SEC-17, SECBUG-02).
    """

    catalog: tuple[CheckMeta, ...]
    correlation_checks: tuple[RegisteredCheck, ...]
    artifacts: Mapping[str, Artifact]
    nodes: Mapping[str, ArtifactNode]
    done: Mapping[str, ArtifactDone]
    settings: ScanSettings
    limits: Limits
    is_enabled: Callable[[Any], bool] = lambda _spec: True
    severity_overrides: Mapping[str, str] = field(default_factory=dict)
    missing_reason: SkipReason = SkipReason.TIMEOUT
    extra_incomplete_reasons: tuple[str, ...] = ()
    extra_warnings: tuple[str, ...] = ()
    exhausted: Mapping[str, str] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class AggregateResult:
    """Report-ready output of the aggregate stage."""

    artifacts: tuple[Artifact, ...]
    tree: tuple[ArtifactNode, ...]
    check_results: tuple[CheckResult, ...]
    findings: tuple[Finding, ...]
    iocs: tuple[IOC, ...]
    check_stats: ScanStats
    finding_stats: FindingStats
    limit_events: tuple[LimitEvent, ...]
    analysis_incomplete: bool
    incomplete_reasons: tuple[str, ...]
    warnings: tuple[str, ...]


def normalize_value(value: str) -> str:
    """Whitespace-normalised, case-folded evidence value (dedup and suppression)."""
    return _SEP.join(value.split()).casefold()


#: Generic families whose raw-substring evidence is matched by containment (ANL-18).
_CONTAINMENT_FAMILY: Final = ("STR-",)
#: Shortest value taking part in a containment match.
_MIN_CONTAINED: Final = 6
_TRAILING_NOISE: Final = "`'\"\x00 ;,)]}>"


def _contained(specific: set[str], generic: set[str]) -> set[str]:
    r"""Generic values describing the same thing as a specific value (ANL-18).

    Specific checks write ``field=value`` (``IconFile=\\h\i.ico``), the STR
    family writes the raw substring (``\\h\i.ico`` plus a stray trailing
    byte). A generic value matches when, after stripping trailing noise, it is
    contained in a specific value, or a specific value's part after ``=`` is
    contained in it; both sides must be at least 6 characters.
    """
    parts = {v.split("=", 1)[1] if "=" in v else v for v in specific}
    out = set()
    for g in generic:
        core = g.rstrip(_TRAILING_NOISE)
        if len(core) < _MIN_CONTAINED:
            continue
        if any(core in v for v in specific) or any(
            len(p) >= _MIN_CONTAINED and p in g for p in parts
        ):
            out.add(g)
    return out


@dataclass(slots=True)
class _Merged:
    check_id: str
    artifact_id: str
    severity: Severity
    severity_base: Severity
    reasons: list[str]
    evidence: list[Evidence]
    confidence: FindingConfidence
    kind: EvidenceKind
    title: str | None
    details: list[str]
    extra_attack: list[str]
    extra_tags: list[str]
    suppressed_by: str | None = None
    confidence_explicit: bool = True

    @property
    def ref(self) -> str:
        return f"{self.check_id}@{self.artifact_id}"


def _merge_evidence(items: Iterable[Evidence]) -> list[Evidence]:
    merged: dict[tuple[str, str], Evidence] = {}
    for ev in items:
        key = ev.dedup_key
        prev = merged.get(key)
        if prev is None:
            merged[key] = ev
            continue
        offsets = tuple(dict.fromkeys((*prev.offsets, *ev.offsets)))[:5]
        merged[key] = replace(
            prev,
            occurrences=prev.occurrences + ev.occurrences,
            offsets=offsets,
            raises_severity=prev.raises_severity or ev.raises_severity,
        )
    return list(merged.values())


def _evidence_order(ev: Evidence) -> tuple[int, float]:
    first = ev.offsets[0] if ev.offsets else (ev.location.offset if ev.location else None)
    return (0 if ev.raises_severity else 1, float(first) if first is not None else float("inf"))


def _merge_drafts(
    meta: CheckMeta, artifact_id: str, drafts: list[FindingDraft], override: str | None
) -> _Merged:
    default = meta.default_severity
    effective = [d.severity or default for d in drafts]
    severity = Severity.max_of(*effective)
    reasons = list(
        dict.fromkeys(
            d.severity_reason
            for d, s in zip(drafts, effective, strict=True)
            if d.severity_reason and s is severity and s is not default
        )
    )
    base = default
    if override is not None:
        base = severity = Severity(override)
        reasons = ["severity set by configuration"]
    kinds = [d.strongest_kind() for d in drafts]
    confidences = [d.confidence or d.strongest_kind().default_confidence() for d in drafts]
    return _Merged(
        check_id=meta.id,
        artifact_id=artifact_id,
        severity=severity,
        severity_base=base,
        reasons=reasons,
        evidence=_merge_evidence(e for d in drafts for e in d.evidence),
        confidence=max(confidences, key=lambda c: c.rank),
        kind=max(kinds, key=lambda k: k.rank),
        title=next((d.title for d in drafts if d.title), None),
        details=list(dict.fromkeys(d.detail for d in drafts if d.detail)),
        extra_attack=list(dict.fromkeys(a for d in drafts for a in d.extra_attack)),
        extra_tags=list(dict.fromkeys(t for d in drafts for t in d.extra_tags)),
        confidence_explicit=any(d.confidence is not None for d in drafts),
    )


class _Aggregator:
    def __init__(self, inp: AggregateInput) -> None:
        self.inp = inp
        self.warnings: list[str] = list(inp.extra_warnings)
        self.metas: dict[str, CheckMeta] = {m.id: m for m in inp.catalog}
        for item in inp.correlation_checks:
            self.metas[item.spec.id] = CheckMeta.from_spec(item.spec)
        self.artifacts = dict(sorted(inp.artifacts.items()))
        self.limit_events: list[LimitEvent] = []

    # A1 + A2 ------------------------------------------------------------
    def collect_results(self) -> tuple[dict[tuple[str, str], CheckResult], list[DraftRecord]]:
        results: dict[tuple[str, str], CheckResult] = {}
        drafts: list[DraftRecord] = []
        catalog_ids = {m.id for m in self.inp.catalog}
        dropped = 0
        for aid, done in sorted(self.inp.done.items()):
            if aid not in self.artifacts or done.artifact.id != aid:
                dropped += 1
                continue
            self.limit_events.extend(done.limit_events)
            for r in done.check_results:
                key = (r.check_id, r.artifact_id)
                if r.artifact_id != aid or r.check_id not in catalog_ids or key in results:
                    dropped += 1
                    continue
                results[key] = replace(r, finding_ids=())
            drafts.extend(d for d in done.drafts if d.artifact_id == aid)
        if dropped:
            self.warnings.append(f"ipc_dropped_records:{dropped}")
        self._synthesise(results)
        drafts.extend(self._exhaustion(results))
        return results, drafts

    def _exhaustion(self, results: dict[tuple[str, str], CheckResult]) -> list[DraftRecord]:
        """Counted finding for every artifact whose analysis was killed (SEC-17, SECBUG-02).

        Padding a malicious document until the parser hits the watchdog or the
        memory limit used to erase every finding (``malicious 70`` ->
        ``inconclusive 0``). Resource exhaustion is itself an evasion signal:
        it is reported as a high-severity ``GEN-022`` finding (static-structure)
        on the killed artifact, which keeps the score at least in the
        ``suspicious`` band and never lowers it.
        """
        if EXHAUSTION_CHECK not in self.metas:
            if self.inp.exhausted or any(
                ev.limit is LimitName.ARTIFACT_TIMEOUT for ev in self.limit_events
            ):
                self.warnings.append("exhaustion_finding_unavailable")
            return []
        exhausted = dict(self.inp.exhausted)
        for ev in self.limit_events:  # check phase cut by the artifact time budget
            if ev.limit is LimitName.ARTIFACT_TIMEOUT and ev.artifact_id:
                exhausted.setdefault(ev.artifact_id, "artifact_time_budget:checks")
        out: list[DraftRecord] = []
        for aid, why in sorted(exhausted.items()):
            if aid not in self.artifacts:
                continue
            key = (EXHAUSTION_CHECK, aid)
            prev = results.get(key)
            if prev is None or prev.status is not CheckStatus.HIT:
                results[key] = CheckResult(
                    EXHAUSTION_CHECK, aid, CheckStatus.HIT, detail=f"analysis killed: {why}"
                )
            draft = FindingDraft(
                evidence=(
                    Evidence(
                        EvidenceForm.METRIC,
                        f"analysis_killed={why} limit=artifact_timeout_s/memory",
                        kind=EvidenceKind.STATIC_STRUCTURE,
                        raises_severity=True,
                    ),
                ),
                severity=Severity.HIGH,
                severity_reason="parser resource exhaustion - possible evasion (SEC-17)",
                confidence=FindingConfidence.MEDIUM,
                title="Parser resource exhaustion - possible evasion",
                detail=(
                    "The analysis of this artifact was killed (watchdog, memory limit or "
                    "deadline); crafted padding that exhausts parsers is an anti-analysis "
                    "technique. Findings of other artifacts are kept."
                ),
                extra_tags=("anti-analysis",),
            )
            out.append(DraftRecord(EXHAUSTION_CHECK, aid, draft))
        return out

    def _synthesise(self, results: dict[tuple[str, str], CheckResult]) -> None:
        for aid, art in self.artifacts.items():
            for meta in self.inp.catalog:
                if (meta.id, aid) in results:
                    continue
                applies = art.real_type.value in meta.types and (art.is_root or not meta.root_only)
                results[(meta.id, aid)] = (
                    CheckResult(
                        meta.id, aid, CheckStatus.NOT_APPLICABLE, detail="worker terminated"
                    )
                    if not applies
                    else CheckResult(
                        meta.id,
                        aid,
                        CheckStatus.SKIPPED,
                        skip_reason=self.inp.missing_reason,
                        detail="worker terminated",
                    )
                )

    # A3 ------------------------------------------------------------------
    def merge(
        self, results: Mapping[tuple[str, str], CheckResult], drafts: Iterable[DraftRecord]
    ) -> dict[tuple[str, str], _Merged]:
        groups: dict[tuple[str, str], list[FindingDraft]] = {}
        for rec in drafts:
            key = (rec.check_id, rec.artifact_id)
            result = results.get(key)
            if (
                result is None
                or result.status is not CheckStatus.HIT
                or rec.check_id not in self.metas
            ):
                continue
            groups.setdefault(key, []).append(rec.draft)
        merged: dict[tuple[str, str], _Merged] = {}
        for (cid, aid), items in sorted(groups.items()):
            override = self.inp.severity_overrides.get(cid)
            merged[(cid, aid)] = _merge_drafts(self.metas[cid], aid, items, override)
        return merged

    # A4 ------------------------------------------------------------------
    def suppress(self, merged: dict[tuple[str, str], _Merged]) -> None:
        original = {k: {normalize_value(e.value) for e in m.evidence} for k, m in merged.items()}
        removals: dict[tuple[str, str], set[str]] = {}
        first_by: dict[tuple[str, str], str] = {}
        known = set(self.metas)
        for sid in sorted(self.metas):
            for xid in self.metas[sid].suppresses:
                if xid not in known:
                    self.warnings.append(f"unknown_suppression_target:{sid}->{xid}")
                    continue
                for (cid, aid), values in original.items():
                    if cid != sid:
                        continue
                    target = (xid, aid)
                    overlap = values & original.get(target, set())
                    if xid.startswith(_CONTAINMENT_FAMILY):
                        overlap |= _contained(values, original.get(target, set()))
                    if overlap:
                        removals.setdefault(target, set()).update(overlap)
                        first_by.setdefault(target, sid)
        for target, values in removals.items():
            item = merged[target]
            kept = [e for e in item.evidence if normalize_value(e.value) not in values]
            if kept:
                item.evidence = kept
            else:
                item.suppressed_by = first_by[target]

    # A4b -----------------------------------------------------------------
    def suppress_member_echo(
        self, merged: dict[tuple[str, str], _Merged], tree: tuple[ArtifactNode, ...]
    ) -> None:
        """Drop evidence a parent only "sees" because it contains a child's bytes.

        Containers that store members uncompressed (ISO, TAR, stored ZIP, OLE
        streams ...) expose their children's raw bytes, so string/signature
        checks would report the same observation on the container *and* on
        the member. The member owns the observation (it is the more precise
        location): matching evidence values of the same check are removed from
        every ancestor, and an ancestor finding left without evidence gets
        ``suppressed_by`` set to its own check id (catalog 8: one finding per
        observation; suppressed findings stay visible but are not counted).
        """
        node_art = {n.node_id: n.artifact_id for n in tree}
        parent: dict[str, str] = {}
        for node in tree:
            if node.parent_node_id is not None:
                parent.setdefault(node.artifact_id, node_art[node.parent_node_id])
        values = {k: {normalize_value(e.value) for e in m.evidence} for k, m in merged.items()}
        removals: dict[tuple[str, str], set[str]] = {}
        owner: dict[tuple[str, str], str] = {}
        for (cid, aid), child_values in sorted(values.items()):
            # A member finding suppressed by a more specific check (STR-010 by
            # LNK-004) still owns the observation: the container copy goes too.
            seen: set[str] = set()
            ancestor = parent.get(aid)
            while ancestor is not None and ancestor not in seen:
                seen.add(ancestor)
                overlap = child_values & values.get((cid, ancestor), set())
                if overlap:
                    removals.setdefault((cid, ancestor), set()).update(overlap)
                    owner.setdefault((cid, ancestor), merged[(cid, aid)].ref)
                ancestor = parent.get(ancestor)
        for target, drop in removals.items():
            item = merged[target]
            if item.suppressed_by is not None:
                continue
            kept = [e for e in item.evidence if normalize_value(e.value) not in drop]
            if kept:
                moved_raise = any(e.raises_severity for e in item.evidence if e not in kept)
                item.evidence = kept
                if (
                    moved_raise
                    and not any(e.raises_severity for e in kept)
                    and item.severity.rank > item.severity_base.rank
                ):
                    # The evidence that raised the severity belongs to the member now;
                    # the container keeps only its own observation at base severity.
                    item.severity = item.severity_base
                    item.reasons = []
            else:
                # The member's finding id replaces the ref in A6 (ANL-11: no self-reference).
                item.suppressed_by = owner[target]

    # A5 ------------------------------------------------------------------
    def correlate(
        self, merged: dict[tuple[str, str], _Merged], tree: tuple[ArtifactNode, ...]
    ) -> list[CheckResult]:
        if not self.inp.correlation_checks:
            return []
        provisional = tuple(
            ProvisionalFinding(
                ref=m.ref,
                check_id=m.check_id,
                artifact_id=m.artifact_id,
                severity=m.severity,
                severity_base=m.severity_base,
                evidence=tuple(m.evidence),
                suppressed=m.suppressed_by is not None,
            )
            for _, m in sorted(merged.items())
        )
        run = run_correlation(
            self.inp.correlation_checks,
            artifacts=self.artifacts,
            tree=tree,
            findings=provisional,
            settings=self.inp.settings,
            is_enabled=self.inp.is_enabled,
            timeout_s=float(self.inp.limits.check_timeout_s),
        )
        results = {(r.check_id, r.artifact_id): r for r in run.results}
        merged.update(self.merge(results, run.drafts))
        return list(run.results)

    # A6 + A7 -------------------------------------------------------------
    def build_findings(
        self, merged: dict[tuple[str, str], _Merged], paths: Mapping[str, tuple[str, ...]]
    ) -> list[Finding]:
        def order(key: tuple[str, str]) -> tuple[int, str, str]:
            art = self.artifacts.get(key[1])
            return (art.depth if art else 0, key[1], key[0])

        keys = sorted(merged, key=order)
        cap = self.inp.limits.max_findings_per_root
        if len(keys) > cap:
            self.limit_events.append(
                limit_event_for(LimitName.FINDINGS, self.inp.limits, None, f"{len(keys)} findings")
            )
            keys = keys[:cap]
        ids = {merged[k].ref: finding_id(i) for i, k in enumerate(keys, start=1)}
        findings = []
        for key in keys:
            item = merged[key]
            art = self.artifacts.get(item.artifact_id)
            findings.append(self._finding(item, ids, art, paths.get(item.artifact_id, ())))
        return findings

    def _finding(
        self,
        item: _Merged,
        ids: Mapping[str, str],
        art: Artifact | None,
        paths: tuple[str, ...],
    ) -> Finding:
        meta = self.metas[item.check_id]
        evidence = [
            replace(e, value=ids.get(e.value, e.value)) if e.form is EvidenceForm.FINDING_REF else e
            for e in sorted(item.evidence, key=_evidence_order)
        ]
        description = _SEP.join(
            [meta.description, *item.details]
            + ([f"Severity raised: {'; '.join(item.reasons)}."] if item.reasons else [])
        )
        family = meta.id.split("-", 1)[0].lower()
        return Finding(
            id=ids[item.ref],
            check_id=meta.id,
            check_version=meta.version,
            title=item.title or meta.title,
            severity=item.severity,
            severity_base=item.severity_base,
            confidence=item.confidence,
            evidence_kind=item.kind,
            score_category=meta.score_category,
            artifact_id=item.artifact_id,
            artifact_sha256=art.sha256 if art else "",
            artifact_paths=paths,
            evidence=tuple(evidence[:MAX_EVIDENCE_ITEMS]),
            description=description,
            recommendation=meta.recommendation,
            check_slug=meta.slug,
            severity_reason="; ".join(item.reasons) or None,
            location=next((e.location for e in evidence if e.location is not None), None),
            evidence_total=len(evidence),
            evidence_truncated=len(evidence) > MAX_EVIDENCE_ITEMS,
            attack=tuple(dict.fromkeys((*meta.attack, *item.extra_attack))),
            references=meta.references,
            tags=tuple(
                dict.fromkeys((family, meta.score_category.value, *meta.tags, *item.extra_tags))
            ),
            dedup_key=meta.dedup_key,
            rule_ref=meta.rule_ref,
            suppressed_by=_suppressed_ref(item.suppressed_by, ids),
            confidence_source="explicit" if item.confidence_explicit else "derived",
            severity_rationale=meta.severity_rationale,
            fp_note=meta.fp_note,
        )


def _suppressed_ref(value: str | None, ids: Mapping[str, str]) -> str | None:
    """Rewrite a ``<check>@<artifact>`` suppressor ref to its finding id (ANL-11)."""
    if value is None or "@" not in value:
        return value
    return ids.get(value, value.split("@", 1)[0])


def _paths(
    artifacts: Mapping[str, Artifact], tree: tuple[ArtifactNode, ...]
) -> dict[str, tuple[str, ...]]:
    out: dict[str, list[str]] = {aid: [] for aid in artifacts}
    for node in tree:
        if node.artifact_id in out and not node.cycle:
            out[node.artifact_id].append(node.path)
    return {aid: tuple(p) for aid, p in out.items()}


def _incomplete(
    results: Iterable[CheckResult], limit_events: Iterable[LimitEvent], extra: Iterable[str]
) -> tuple[str, ...]:
    reasons = set(extra)
    for ev in limit_events:
        reasons.add(f"limit:{ev.limit.value}:{ev.artifact_id or '-'}")
    for r in results:
        if r.skip_reason is SkipReason.TIMEOUT:
            reasons.add(f"timeout:{r.artifact_id}")
        elif r.skip_reason is SkipReason.PARSE_FAILED:
            reasons.add(f"parse_failed:{r.artifact_id}")
        elif r.status is CheckStatus.ERROR:
            # SECBUG-06 / T-23: a crashing check is a coverage gap, never "clean".
            reasons.add(f"check_error:{r.check_id}@{r.artifact_id}")
    return tuple(sorted(reasons))


def aggregate(inp: AggregateInput) -> AggregateResult:
    """Run steps A1-A10 and return report-ready data.

    Raises:
        CountingInvariantError: If the counting invariant is violated (pipeline bug).
    """
    agg = _Aggregator(inp)
    tree = tuple(n for _, n in sorted(inp.nodes.items(), key=lambda kv: int(kv[0].split("-")[1])))
    results, drafts = agg.collect_results()
    merged = agg.merge(results, drafts)
    agg.suppress(merged)
    agg.suppress_member_echo(merged, tree)
    cmb_results = agg.correlate(merged, tree)
    all_results = list(results.values()) + cmb_results
    paths = _paths(agg.artifacts, tree)
    findings = agg.build_findings(merged, paths)
    by_pair: dict[tuple[str, str], list[str]] = {}
    for f in findings:
        by_pair.setdefault((f.check_id, f.artifact_id), []).append(f.id)
    depth = {aid: a.depth for aid, a in agg.artifacts.items()}
    ordered = sorted(
        (
            replace(r, finding_ids=tuple(by_pair.get((r.check_id, r.artifact_id), ())))
            for r in all_results
        ),
        key=lambda r: (depth.get(r.artifact_id, 0), r.artifact_id, r.check_id),
    )
    first_path = {aid: (p[0] if p else aid) for aid, p in paths.items()}
    stats = compute_scan_stats(
        ordered,
        registered_checks=len(inp.catalog) + len(inp.correlation_checks),
        artifact_ids=tuple(agg.artifacts),
        artifact_paths=first_path,
        artifact_types={aid: a.real_type for aid, a in agg.artifacts.items()},
        missing_dependencies=(
            r.detail
            for r in ordered
            if r.skip_reason is SkipReason.MISSING_DEPENDENCY and r.detail in OPTIONAL_PACKAGES
        ),
    )
    limit_events = tuple(
        sorted(
            dict.fromkeys(agg.limit_events),
            key=lambda e: (e.artifact_id or "", e.limit.value, e.detail),
        )
    )
    reasons = _incomplete(ordered, limit_events, inp.extra_incomplete_reasons)
    iocs = collect_iocs(
        findings,
        allowlist=inp.settings.ioc_allowlist,
        max_iocs=inp.limits.max_iocs_per_root,
        extra=(i for d in inp.done.values() for i in d.iocs),
    )
    return AggregateResult(
        artifacts=tuple(agg.artifacts.values()),
        tree=tree,
        check_results=tuple(ordered),
        findings=tuple(findings),
        iocs=iocs,
        check_stats=stats,
        finding_stats=compute_finding_stats(findings),
        limit_events=limit_events,
        analysis_incomplete=bool(reasons),
        incomplete_reasons=reasons,
        warnings=tuple(sorted(set(agg.warnings))),
    )
