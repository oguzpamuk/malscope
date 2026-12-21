"""Core data models shared by every work package.

Design rules (docs/design/05_ARCHITECTURE.md section 4):

* Every model is a ``frozen`` + ``slots`` dataclass made only of JSON-safe
  types (str, int, float, bool, None, StrEnum, tuple, dict[str, ...]). This
  makes them safe to cross the worker -> orchestrator boundary through
  :mod:`malscope.core.serde` without pickle (ADR-07, SEC-04).
* No model contains ``bytes``. Raw sample bytes live only inside the worker
  (:class:`malscope.core.context.ByteView`).
* Sample-derived strings are stored *raw but truncated*; sanitisation happens
  at render time (SEC-50).
"""

from __future__ import annotations

from dataclasses import dataclass, field

from malscope.core.enums import (
    AIStatus,
    CheckStatus,
    EvidenceForm,
    EvidenceKind,
    FinalScoreSource,
    FindingConfidence,
    IntelStatus,
    IntelVerdict,
    LimitName,
    LocationKind,
    RiskLevel,
    ScoreCategory,
    ScoreConfidence,
    Severity,
    SkipReason,
    Verdict,
)
from malscope.core.filetypes import FileType

__all__ = [
    "IOC",
    "MAX_EVIDENCE_ITEMS",
    "MAX_EVIDENCE_VALUE_CHARS",
    "REPORT_SCHEMA_VERSION",
    "AIScoreResult",
    "Artifact",
    "ArtifactNode",
    "ArtifactStats",
    "CategoryScore",
    "CheckResult",
    "ChildSummary",
    "Contribution",
    "Evidence",
    "ExtractionRecord",
    "Finding",
    "FindingDraft",
    "FindingStats",
    "Hashes",
    "IntelIndicator",
    "IntelResult",
    "KeyFinding",
    "LimitEvent",
    "Location",
    "PolicyAction",
    "Report",
    "ScanStats",
    "ScoreResult",
    "ScoringResult",
    "SecondaryType",
    "TargetInfo",
    "ThreatIntel",
    "TokenUsage",
    "ToolInfo",
    "TypeInfo",
    "truncate_middle",
]

REPORT_SCHEMA_VERSION = "malscope.report/1"
#: PRD FR-25: evidence value is at most 512 characters.
MAX_EVIDENCE_VALUE_CHARS = 512
#: Catalog 5.1: at most 20 evidence items per finding.
MAX_EVIDENCE_ITEMS = 20


def truncate_middle(value: str, limit: int = MAX_EVIDENCE_VALUE_CHARS) -> tuple[str, bool]:
    """Shorten ``value`` to ``limit`` characters by cutting the middle.

    Returns:
        The possibly shortened string and whether it was truncated.
    """
    if len(value) <= limit:
        return value, False
    keep = limit - 1
    head = keep // 2 + keep % 2
    tail = keep // 2
    return value[:head] + "…" + (value[-tail:] if tail else ""), True


# --------------------------------------------------------------------------- #
# Artifacts and type information
# --------------------------------------------------------------------------- #


@dataclass(frozen=True, slots=True)
class Hashes:
    """Content hashes of an artifact (Hash stage). ``sha256`` is the identity."""

    sha256: str
    md5: str
    sha1: str
    ssdeep: str | None = None
    tlsh: str | None = None
    #: Type-specific hashes filled after parsing, e.g. ``{"imphash": "..."}``.
    extra: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class SecondaryType:
    """Another valid format found at ``offset`` > 0 (FR-09, polyglot)."""

    type: FileType
    offset: int


@dataclass(frozen=True, slots=True)
class TypeInfo:
    """Result of the TypeDetect stage (FR-06..FR-10).

    Attributes:
        real_type: Content-derived type; never derived from the extension.
        confidence: Detection confidence (``high``/``medium``/``low``, FR-08).
        subtype: Optional finer label (e.g. ``docx``, ``xlsm``, ``pe32+``).
        claimed_extension: Lower-cased last extension of the display name.
        secondary_types: Additional embedded formats at offset > 0.
        reasons: Short, sample-free detector notes (signature ids).
    """

    real_type: FileType
    confidence: FindingConfidence
    subtype: str | None = None
    claimed_extension: str | None = None
    secondary_types: tuple[SecondaryType, ...] = ()
    reasons: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class Location:
    """Position of an artifact inside its parent, or of evidence inside an artifact.

    Only the fields meaningful for ``kind`` are set (FR-25 ``location``).
    ``path`` holds a sample-derived name (stream path, part name, entry name)
    in *display* form; it is never used as a filesystem path (SEC-21).
    """

    kind: LocationKind
    offset: int | None = None
    length: int | None = None
    path: str | None = None
    section: str | None = None
    rva: int | None = None
    object_id: int | None = None
    line: int | None = None
    resource_id: str | None = None


@dataclass(frozen=True, slots=True)
class ExtractionRecord:
    """How a child was produced (FR-12 layer record)."""

    extractor: str
    extractor_version: str
    location: Location
    #: Decode chain applied after extraction, e.g. ``("base64", "gzip")`` or ``("xor:0x5a",)``.
    decode_chain: tuple[str, ...] = ()
    #: Raw entry name, base64-encoded (``name_raw``, SEC-21); ``None`` if unnamed.
    name_raw_b64: str | None = None
    password_used: str | None = None
    #: True if the name was made up by the pipeline (``script0.js``, ``obj6.js``,
    #: ``<extractor@off>``) and never shown to a user; name-deception checks skip it (ANL-02).
    name_synthetic: bool = False

    @property
    def is_decoded(self) -> bool:
        """Return True if the child came out of a pure-data decode step."""
        return bool(self.decode_chain)


@dataclass(frozen=True, slots=True)
class Artifact:
    """A unique byte sequence under analysis (root or child), keyed by SHA256.

    The same content found at several places is analysed once (FR-13); its
    positions are :class:`ArtifactNode` entries referencing ``id``.

    Attributes:
        id: ``A-0001`` (root) ... in BFS discovery order.
        hashes: Content hashes; ``hashes.sha256`` is unique within a report.
        size: Size in bytes of the analysed content (after truncation, if any).
        declared_size: Original size if it exceeded the root size limit.
        type_info: TypeDetect result.
        name_display: Sanitised display name (``safety.text.display_name``).
        depth: Depth of the *first* node where this content was found (root = 0).
        parent_id: Artifact id of the first parent (``None`` for the root).
        extraction: Layer record of the first occurrence (``None`` for root).
        truncated: True if only a prefix was analysed (root size limit).
    """

    id: str
    hashes: Hashes
    size: int
    type_info: TypeInfo
    name_display: str
    depth: int
    parent_id: str | None = None
    extraction: ExtractionRecord | None = None
    declared_size: int | None = None
    truncated: bool = False

    @property
    def sha256(self) -> str:
        """Shortcut for ``hashes.sha256``."""
        return self.hashes.sha256

    @property
    def real_type(self) -> FileType:
        """Shortcut for ``type_info.real_type``."""
        return self.type_info.real_type

    @property
    def is_root(self) -> bool:
        """Return True for the root artifact."""
        return self.parent_id is None


@dataclass(frozen=True, slots=True)
class ArtifactNode:
    """A position in the artifact tree (CL 2.2). Several nodes may share an artifact."""

    node_id: str
    artifact_id: str
    parent_node_id: str | None
    depth: int
    #: Human path, e.g. ``invoice.zip > Invoice.iso > Invoice.pdf.lnk`` (display names).
    path: str
    extraction: ExtractionRecord | None = None
    #: True if this content was already analysed at another node (FR-13).
    duplicate: bool = False
    #: True if the node closes a cycle (same SHA256 as an ancestor, SEC-13).
    cycle: bool = False
    #: Set when the child was not extracted/analysed (e.g. ``limit_reached``).
    not_analyzed_reason: SkipReason | None = None


@dataclass(frozen=True, slots=True)
class ChildSummary:
    """What a check can know about a direct child of its artifact (``ctx.children``)."""

    artifact_id: str
    sha256: str
    real_type: FileType
    size: int
    name_display: str
    extraction: ExtractionRecord


@dataclass(frozen=True, slots=True)
class LimitEvent:
    """A limit that was enforced (feeds GEN-022, ``analysis_incomplete``, SEC-17)."""

    limit: LimitName
    threshold: int
    observed: int
    artifact_id: str | None = None
    detail: str = ""


# --------------------------------------------------------------------------- #
# Evidence and findings
# --------------------------------------------------------------------------- #


@dataclass(frozen=True, slots=True)
class Evidence:
    """One concrete observation backing a finding (catalog 5.2).

    Attributes:
        form: Shape of the evidence (import, string, field, pattern, ...).
        value: Raw, untrusted, sample-derived value; truncated to 512 chars on
            creation. Never sanitised here: renderers do it (SEC-50).
        kind: Evidence kind, drives the score factor (ADR-03).
        location: Where it was observed (offset, section, stream ...).
        pattern_id: Registry id of the pattern that matched (``PS_DL_01``).
        occurrences: Number of identical (form, value) occurrences merged.
        offsets: First (at most 5) offsets of those occurrences.
        hex_preview: Optional short hex preview; NEVER sent to the AI (AIS 3.1).
        raises_severity: True if this item triggered a severity escalation.
        truncated: True if ``value`` was shortened.
    """

    form: EvidenceForm
    value: str
    kind: EvidenceKind = EvidenceKind.STATIC_STRING
    location: Location | None = None
    pattern_id: str | None = None
    occurrences: int = 1
    offsets: tuple[int, ...] = ()
    hex_preview: str | None = None
    raises_severity: bool = False
    truncated: bool = False

    def __post_init__(self) -> None:
        value, cut = truncate_middle(self.value)
        if cut:
            object.__setattr__(self, "value", value)
            object.__setattr__(self, "truncated", True)
        if len(self.offsets) > 5:
            object.__setattr__(self, "offsets", self.offsets[:5])
        if self.hex_preview is not None and len(self.hex_preview) > 96:
            object.__setattr__(self, "hex_preview", self.hex_preview[:96])

    @property
    def dedup_key(self) -> tuple[str, str]:
        """Return the evidence de-duplication key ``(form, normalised value)``."""
        return (self.form.value, " ".join(self.value.split()).casefold())


@dataclass(frozen=True, slots=True)
class FindingDraft:
    """What a check returns for one hit. The engine turns it into a :class:`Finding`.

    A check returns at most one draft per artifact (ADR-02); several matches
    are several ``evidence`` items of the same draft. If the engine receives
    several drafts for the same (check, artifact), it merges them.

    Attributes:
        evidence: At least one evidence item.
        severity: Effective severity; ``None`` means ``spec.default_severity``.
        severity_reason: Mandatory when ``severity`` differs from the default (FR-27).
        confidence: ``None`` derives it from the strongest evidence kind.
        evidence_kind: ``None`` uses the strongest kind among ``evidence``.
        title: Optional override of ``spec.title`` (English, no sample text).
        detail: Optional extra English sentence appended to the description.
        extra_attack: ATT&CK ids added to ``spec.attack`` for this hit.
        extra_tags: Tags added to the default tags.
    """

    evidence: tuple[Evidence, ...]
    severity: Severity | None = None
    severity_reason: str | None = None
    confidence: FindingConfidence | None = None
    evidence_kind: EvidenceKind | None = None
    title: str | None = None
    detail: str | None = None
    extra_attack: tuple[str, ...] = ()
    extra_tags: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not self.evidence:
            raise ValueError("FindingDraft requires at least one Evidence")

    def strongest_kind(self) -> EvidenceKind:
        """Return ``evidence_kind`` or the strongest kind among the evidence items."""
        if self.evidence_kind is not None:
            return self.evidence_kind
        return max((e.kind for e in self.evidence), key=lambda k: k.rank)


@dataclass(frozen=True, slots=True)
class Finding:
    """A merged, report-ready finding (PRD FR-25, catalog 3.2, ADR-02).

    Merge key: ``(check_id, artifact_sha256)``. Suppressed findings stay in the
    report with ``suppressed_by`` set but are excluded from counts and scores.
    """

    id: str
    check_id: str
    check_version: str
    title: str
    severity: Severity
    severity_base: Severity
    confidence: FindingConfidence
    evidence_kind: EvidenceKind
    score_category: ScoreCategory
    artifact_id: str
    artifact_sha256: str
    #: All tree paths where the artifact occurs (FR-13, catalog 5.1).
    artifact_paths: tuple[str, ...]
    evidence: tuple[Evidence, ...]
    description: str
    recommendation: str
    check_slug: str | None = None
    severity_reason: str | None = None
    location: Location | None = None
    evidence_total: int = 0
    evidence_truncated: bool = False
    attack: tuple[str, ...] = ()
    references: tuple[str, ...] = ()
    tags: tuple[str, ...] = ()
    #: Score dedup group (catalog 9.3 ``dedup_key``); ``None`` = check id.
    dedup_key: str | None = None
    #: Optional ``weights.toml`` rule key (catalog ``rule_ref``).
    rule_ref: str | None = None
    #: Id of the more specific check that suppressed this finding (catalog 5.3).
    suppressed_by: str | None = None
    #: True if prompt-injection patterns were detected in this finding's evidence.
    injection_marker: bool = False
    #: ``explicit`` (a check set the confidence) or ``derived`` (from the evidence
    #: kind); the scorer applies the confidence factor only to explicit ones (ANL-01).
    confidence_source: str = "explicit"
    #: Why the check's base severity was chosen (catalog 1 principle 5, ANL-21).
    severity_rationale: str | None = None
    #: Known false-positive sources of the check (catalog 1 principle 5, ANL-21).
    fp_note: str | None = None

    @property
    def counts(self) -> bool:
        """Return True if the finding counts towards stats and scores (ADR-02)."""
        return self.suppressed_by is None


@dataclass(frozen=True, slots=True)
class IOC:
    """Machine-readable indicator (FR-40). ``value`` is NOT defanged here."""

    kind: str  # url | domain | ipv4 | ipv6 | email | hash | path | registry | mutex
    value: str
    artifact_id: str
    finding_ids: tuple[str, ...] = ()
    first_offset: int | None = None
    occurrences: int = 1


# --------------------------------------------------------------------------- #
# Check results and statistics
# --------------------------------------------------------------------------- #


@dataclass(frozen=True, slots=True)
class CheckResult:
    """Exactly one record per (registered check, artifact) pair (FR-18).

    Attributes:
        detail: Sample-free short reason (``pefile``, ``budget: depth``) for
            ``skipped``; exception type + sanitised message for ``error``.
        finding_ids: Final ids of findings produced by this pair (filled by Aggregate).
        metrics: Secondary counters, e.g. ``{"patterns_evaluated": 42,
            "yara_rules_evaluated": 50}`` (catalog K3/K8).
    """

    check_id: str
    artifact_id: str
    status: CheckStatus
    skip_reason: SkipReason | None = None
    detail: str | None = None
    duration_ms: int = 0
    finding_ids: tuple[str, ...] = ()
    metrics: dict[str, int] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if (self.status is CheckStatus.SKIPPED) != (self.skip_reason is not None):
            raise ValueError("skip_reason is required iff status is skipped")


@dataclass(frozen=True, slots=True)
class ArtifactStats:
    """Per-artifact slice of :class:`ScanStats`."""

    artifact_id: str
    path: str
    real_type: FileType
    evaluated: int
    hit: int
    skipped: int
    error: int
    not_applicable: int


@dataclass(frozen=True, slots=True)
class ScanStats:
    """Check counters (PRD FR-19, catalog 4). See ``pipeline.stats.compute_scan_stats``.

    Invariant: ``passed + hit + not_applicable + skipped_total + error ==
    registered_checks * artifacts``.
    """

    registered_checks: int
    artifacts: int
    passed: int
    hit: int
    not_applicable: int
    skipped_total: int
    error: int
    skipped_by_reason: dict[str, int] = field(default_factory=dict)
    #: Missing optional packages behind ``missing_dependency`` skips.
    missing_dependencies: tuple[str, ...] = ()
    by_artifact: tuple[ArtifactStats, ...] = ()
    yara_rules_evaluated: int = 0
    patterns_evaluated: int = 0

    @property
    def evaluated(self) -> int:
        """Headline metric: ``passed + hit``."""
        return self.passed + self.hit

    @property
    def applicable(self) -> int:
        """``passed + hit + skipped + error``."""
        return self.evaluated + self.skipped_total + self.error

    @property
    def coverage_ratio(self) -> float:
        """``evaluated / applicable`` (1.0 when nothing was applicable)."""
        return self.evaluated / self.applicable if self.applicable else 1.0

    def invariant_holds(self) -> bool:
        """Return True if the counting invariant (FR-19, AC-06) holds."""
        total = self.passed + self.hit + self.not_applicable + self.skipped_total + self.error
        return total == self.registered_checks * self.artifacts


@dataclass(frozen=True, slots=True)
class FindingStats:
    """Finding counters. Suppressed findings are excluded from ``total``."""

    total: int
    suppressed: int
    by_severity: dict[str, int]
    #: Non-info, non-suppressed findings.
    risk_relevant: int


# --------------------------------------------------------------------------- #
# Scoring
# --------------------------------------------------------------------------- #


@dataclass(frozen=True, slots=True)
class Contribution:
    """One row of the deterministic contribution table (AIS 7.3)."""

    finding_id: str
    check_id: str
    category: ScoreCategory
    base: float
    base_source: str  # config | check_metadata | severity_default
    evidence_kind: EvidenceKind
    factor: float
    points: float
    note: str | None = None
    #: Factor components (ANL-22): evidence-kind factor and applied confidence factor.
    evidence_factor: float | None = None
    confidence_factor: float | None = None


@dataclass(frozen=True, slots=True)
class CategoryScore:
    """Per-category raw and capped sum."""

    category: ScoreCategory
    cap_min: int
    cap_max: int
    raw: float
    capped: float


@dataclass(frozen=True, slots=True)
class ScoreResult:
    """Deterministic score (``det-v1.0.0``, PRD FR-29/30, AIS 7). Always computed."""

    version: str
    score: int
    raw_total: int
    floor: int
    floor_reason: tuple[str, ...]
    risk_level: RiskLevel
    verdict: Verdict
    confidence: ScoreConfidence
    categories: tuple[CategoryScore, ...]
    contributions: tuple[Contribution, ...]
    weights_calibrated: bool = False


@dataclass(frozen=True, slots=True)
class KeyFinding:
    """AI-declared contributor (AIS 5.1)."""

    id: str
    direction: str  # increases_risk | decreases_risk
    weight: str  # major | moderate | minor
    contribution: str


@dataclass(frozen=True, slots=True)
class TokenUsage:
    """LLM token accounting."""

    input_tokens: int = 0
    output_tokens: int = 0
    cache_read_input_tokens: int = 0
    cache_creation_input_tokens: int = 0


@dataclass(frozen=True, slots=True)
class AIScoreResult:
    """Outcome of the AI stage, successful or not (AIS 5.4 ``meta`` + LLM fields).

    ``score`` is ``None`` whenever ``status`` is not ``ok``; ``reason`` then
    explains why (``no_api_key``, ``--no-ai``, ``schema_invalid`` ...).
    Free-text fields are untrusted model output and are sanitised at render.
    """

    status: AIStatus
    provider: str
    model: str
    prompt_version: str
    reason: str | None = None
    score: int | None = None
    verdict: Verdict | None = None
    confidence: ScoreConfidence | None = None
    rationale: str | None = None
    key_findings: tuple[KeyFinding, ...] = ()
    recommended_actions: tuple[str, ...] = ()
    limitations: tuple[str, ...] = ()
    injection_observed: bool = False
    attempts: int = 0
    latency_ms: int = 0
    request_id: str | None = None
    usage: TokenUsage = field(default_factory=TokenUsage)
    payload_sha256: str | None = None
    payload_bytes: int = 0
    findings_sent: int = 0
    findings_omitted: int = 0
    redactions: dict[str, int] = field(default_factory=dict)
    flags: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class PolicyAction:
    """A guardrail applied by the final-score policy (AIS 4.4)."""

    #: floor_clamp | injection_no_downgrade | score_divergence | incomplete_no_benign |
    #: limited_visibility_no_benign | ...
    code: str
    before: int | None
    after: int | None
    reason: str


@dataclass(frozen=True, slots=True)
class ScoringResult:
    """Final score bundle written to ``report.scoring`` (ADR-06).

    Rules: ``final >= 70`` if a counted critical finding exists;
    ``final >= deterministic.score`` if prompt injection was detected;
    ``|ai - deterministic| > 30`` adds the ``score_divergence`` warning.
    """

    final_score: int
    final_score_source: FinalScoreSource
    clamped: bool
    risk_level: RiskLevel
    verdict: Verdict
    confidence: ScoreConfidence
    deterministic: ScoreResult
    ai: AIScoreResult
    floor: int
    floor_reason: tuple[str, ...] = ()
    injection_detected: bool = False
    warnings: tuple[str, ...] = ()
    policy_applied: tuple[PolicyAction, ...] = ()


# --------------------------------------------------------------------------- #
# Report
# --------------------------------------------------------------------------- #


@dataclass(frozen=True, slots=True)
class ToolInfo:
    """Versions written to the report (FR-38)."""

    tool_version: str
    catalog_version: str
    python_version: str
    dependencies: dict[str, str | None]
    config_sha256: str


@dataclass(frozen=True, slots=True)
class TargetInfo:
    """The scanned root file as given on the command line (FR-04)."""

    name_display: str
    name_raw_b64: str
    size: int
    sha256_before: str
    sha256_after: str | None
    mtime_utc: str | None = None
    zone_identifier: str | None = None


@dataclass(frozen=True, slots=True)
class IntelResult:
    """One provider's answer for one indicator (threat intelligence, passive lookup only).

    ``label`` and ``note`` come from a third-party API: untrusted text, shortened
    and escaped by the renderers like any sample-derived string.
    """

    source: str  # virustotal | malwarebazaar | urlhaus | threatfox | abuseipdb
    verdict: IntelVerdict
    detections: int | None = None
    total: int | None = None
    label: str | None = None
    link: str | None = None
    note: str | None = None
    cached: bool = False


@dataclass(frozen=True, slots=True)
class IntelIndicator:
    """An indicator chosen for lookup, why it was chosen and what the providers said."""

    kind: str  # hash | url | domain | ipv4 | ipv6
    value: str
    reason: str
    verdict: IntelVerdict
    results: tuple[IntelResult, ...] = ()
    artifact_id: str | None = None


@dataclass(frozen=True, slots=True)
class ThreatIntel:
    """Threat-intelligence stage of a report (``Report.threat_intel``).

    ``indicators`` lists every looked-up indicator, including those that no
    provider knows (``not_found``); ``not_selected`` counts IOCs left out by the
    importance policy and the lookup caps.
    """

    status: IntelStatus
    reason: str | None = None
    providers: tuple[str, ...] = ()
    indicators: tuple[IntelIndicator, ...] = ()
    not_selected: int = 0
    duration_ms: int = 0


@dataclass(frozen=True, slots=True)
class Report:
    """Complete per-root report; the JSON reporter serialises it 1:1."""

    schema_version: str
    run_id: str
    tool: ToolInfo
    target: TargetInfo
    started_at: str
    finished_at: str
    duration_ms: int
    artifacts: tuple[Artifact, ...]
    tree: tuple[ArtifactNode, ...]
    check_results: tuple[CheckResult, ...]
    findings: tuple[Finding, ...]
    check_stats: ScanStats
    finding_stats: FindingStats
    iocs: tuple[IOC, ...]
    scoring: ScoringResult
    limits_effective: dict[str, int]
    limit_events: tuple[LimitEvent, ...] = ()
    analysis_incomplete: bool = False
    incomplete_reasons: tuple[str, ...] = ()
    integrity_error: bool = False
    warnings: tuple[str, ...] = ()
    reference_time: str | None = None
    #: Traffic Light Protocol label of the case (``clear`` ... ``red``; SEC-60, SECBUG-11).
    tlp: str | None = None
    #: Passive threat-intelligence lookups (``None`` when the stage did not run).
    threat_intel: ThreatIntel | None = None
