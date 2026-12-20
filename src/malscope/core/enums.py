"""Enumerations shared by every malscope layer.

All enum values are stable, lower-case, machine-readable strings. They appear
verbatim in the JSON report (``schema_version = malscope.report/1``) and must
never be renamed without a schema major bump.

Owner: WP-1 (core). Changes require an interface RFC (see docs/design/05_ARCHITECTURE.md).
"""

from __future__ import annotations

from enum import IntEnum, StrEnum

__all__ = [
    "AIStatus",
    "CheckScope",
    "CheckStatus",
    "EvidenceForm",
    "EvidenceKind",
    "ExitCode",
    "FinalScoreSource",
    "FindingConfidence",
    "IntelStatus",
    "IntelVerdict",
    "LimitName",
    "LocationKind",
    "Priority",
    "RiskLevel",
    "ScoreCategory",
    "ScoreConfidence",
    "Severity",
    "SkipReason",
    "Verdict",
]


class Severity(StrEnum):
    """Finding severity (PRD FR-26, catalog section 2)."""

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        """Return a numeric rank (info=0 ... critical=4) for ordering."""
        return _SEVERITY_RANK[self]

    @classmethod
    def max_of(cls, *items: Severity) -> Severity:
        """Return the highest severity among ``items`` (``INFO`` if empty)."""
        return max(items, key=lambda s: s.rank, default=cls.INFO)


_SEVERITY_RANK: dict[Severity, int] = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


class FindingConfidence(StrEnum):
    """Confidence that a single finding is correct (PRD FR-25).

    Note: this is *finding-level* confidence and intentionally keeps ``medium``.
    Score-level confidence uses :class:`ScoreConfidence` (ADR-05).
    """

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"

    @property
    def rank(self) -> int:
        """Return a numeric rank (low=0 ... high=2)."""
        return {"low": 0, "medium": 1, "high": 2}[self.value]


class ScoreConfidence(StrEnum):
    """Confidence of a risk score, deterministic or AI (ADR-05, CL 11.4)."""

    HIGH = "high"
    MODERATE = "moderate"
    LOW = "low"


class EvidenceKind(StrEnum):
    """How the evidence was obtained; drives the score multiplier (ADR-03).

    ``static-structure`` and ``static-code`` share the same multiplier.
    ``emulated`` does not exist on purpose: malscope never emulates.
    """

    STATIC_CODE = "static-code"
    STATIC_STRUCTURE = "static-structure"
    DECODED_STRING = "decoded-string"
    STATIC_STRING = "static-string"
    INFERRED = "inferred"

    @property
    def rank(self) -> int:
        """Return strength rank used for prioritisation (higher = stronger)."""
        return _EVIDENCE_RANK[self]

    def default_confidence(self) -> FindingConfidence:
        """Return the default finding confidence for this evidence kind (catalog 3.2)."""
        if self in (
            EvidenceKind.STATIC_STRUCTURE,
            EvidenceKind.STATIC_CODE,
            EvidenceKind.DECODED_STRING,
        ):
            return FindingConfidence.HIGH
        if self is EvidenceKind.STATIC_STRING:
            return FindingConfidence.MEDIUM
        return FindingConfidence.LOW


_EVIDENCE_RANK: dict[EvidenceKind, int] = {
    EvidenceKind.DECODED_STRING: 4,
    EvidenceKind.STATIC_CODE: 3,
    EvidenceKind.STATIC_STRUCTURE: 3,
    EvidenceKind.STATIC_STRING: 2,
    EvidenceKind.INFERRED: 1,
}


class EvidenceForm(StrEnum):
    """Shape of an evidence item (catalog 5.2; PRD FR-25 bytes/string/field/code)."""

    IMPORT = "import"
    EXPORT = "export"
    SECTION = "section"
    SEGMENT = "segment"
    STRING = "string"
    FIELD = "field"
    PATTERN = "pattern"
    CHILD = "child"
    METRIC = "metric"
    FINDING_REF = "finding_ref"
    BYTES = "bytes"
    CODE = "code"


class CheckStatus(StrEnum):
    """Exactly one status per (check, artifact) pair (PRD FR-18)."""

    PASSED = "passed"
    HIT = "hit"
    NOT_APPLICABLE = "not_applicable"
    SKIPPED = "skipped"
    ERROR = "error"

    @property
    def is_evaluated(self) -> bool:
        """Return True if the status counts towards the headline metric (FR-19)."""
        return self in (CheckStatus.PASSED, CheckStatus.HIT)


class SkipReason(StrEnum):
    """Mandatory sub-reason of ``skipped`` (PRD FR-18, ADR-10, SEC-42)."""

    MISSING_DEPENDENCY = "missing_dependency"
    DISABLED_BY_CONFIG = "disabled_by_config"
    LIMIT_REACHED = "limit_reached"
    TIMEOUT = "timeout"
    PARSE_FAILED = "parse_failed"
    ENCRYPTED = "encrypted"
    UNSAFE_RUNTIME = "unsafe_runtime"


class ScoreCategory(StrEnum):
    """Deterministic score category (PRD FR-29, catalog 9.3)."""

    DELIVERY = "delivery"
    STRUCTURE = "structure"
    CAPABILITY = "capability"
    SIGNATURE = "signature"
    META = "meta"


class CheckScope(StrEnum):
    """Where a check runs.

    ``artifact`` checks read sample bytes and run inside the sandboxed worker.
    ``correlation`` (CMB) checks read only findings and run in the orchestrator.
    """

    ARTIFACT = "artifact"
    CORRELATION = "correlation"


class Priority(StrEnum):
    """Catalog delivery phase of a check."""

    MVP = "mvp"
    NEXT = "next"


class LocationKind(StrEnum):
    """Kind of position inside a parent artifact or inside the artifact itself."""

    ROOT = "root"
    OFFSET = "offset"
    ARCHIVE_ENTRY = "archive_entry"
    DISK_IMAGE_ENTRY = "disk_image_entry"
    OLE_STREAM = "ole_stream"
    OOXML_PART = "ooxml_part"
    VBA_MODULE = "vba_module"
    PE_SECTION = "pe_section"
    PE_RESOURCE = "pe_resource"
    PE_OVERLAY = "pe_overlay"
    PDF_OBJECT = "pdf_object"
    RTF_OBJECT = "rtf_object"
    LNK_FIELD = "lnk_field"
    HTML_ELEMENT = "html_element"
    TEXT_LINE = "text_line"
    DECODED_BLOB = "decoded_blob"
    TRAILING_DATA = "trailing_data"


class LimitName(StrEnum):
    """Names of enforced resource limits (PRD NFR-03, SEC-10)."""

    ROOT_SIZE = "root_size"
    DEPTH = "depth"
    CHILDREN_PER_ARTIFACT = "children_per_artifact"
    ARTIFACTS_PER_ROOT = "artifacts_per_root"
    TOTAL_UNPACKED_BYTES = "total_unpacked_bytes"
    COMPRESSION_RATIO = "compression_ratio"
    ROOT_TIMEOUT = "root_timeout"
    CHECK_TIMEOUT = "check_timeout"
    MEMORY = "memory"
    ENTRY_SIZE = "entry_size"
    DECODE_LAYERS = "decode_layers"
    PDF_FILTER_CHAIN = "pdf_filter_chain"
    PDF_STREAM_OUTPUT = "pdf_stream_output"
    ARCHIVE_ENTRIES_LISTED = "archive_entries_listed"
    STRINGS = "strings"
    IOCS = "iocs"
    FINDINGS = "findings"
    PARSE_DEPTH = "parse_depth"
    IPC_MESSAGE = "ipc_message"
    FILES_PER_SCAN = "files_per_scan"
    #: Per-artifact time budget (watchdog / check-phase budget, SECBUG-02).
    ARTIFACT_TIMEOUT = "artifact_timeout"


class RiskLevel(StrEnum):
    """Score band (PRD FR-31)."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @classmethod
    def from_score(cls, score: int) -> RiskLevel:
        """Map a 0-100 score to its band (0-19, 20-44, 45-69, 70-100)."""
        if score >= 70:
            return cls.CRITICAL
        if score >= 45:
            return cls.HIGH
        if score >= 20:
            return cls.MEDIUM
        return cls.LOW


class Verdict(StrEnum):
    """Report verdict.

    ``no_static_evidence`` is used instead of ``likely_benign`` when there is no
    finding at all (PRD FR-31: the word "clean" is never used).
    """

    MALICIOUS = "malicious"
    SUSPICIOUS = "suspicious"
    LIKELY_BENIGN = "likely_benign"
    INCONCLUSIVE = "inconclusive"
    NO_STATIC_EVIDENCE = "no_static_evidence"


class AIStatus(StrEnum):
    """Outcome of the AI scoring stage (PRD FR-35, AIS 5.4, SEC-61)."""

    OK = "ok"
    DISABLED = "disabled"
    UNAVAILABLE = "unavailable"
    INVALID_RESPONSE = "invalid_response"
    TIMEOUT = "timeout"
    SKIPPED_LOW_SEVERITY = "skipped_low_severity"
    REDACTION_FAILED = "redaction_failed"


class FinalScoreSource(StrEnum):
    """Where the final score came from (PRD FR-34)."""

    AI = "ai"
    AI_CLAMPED = "ai_clamped"
    DETERMINISTIC_FALLBACK = "deterministic_fallback"


class IntelVerdict(StrEnum):
    """Result of one threat-intelligence lookup, ordered from worst to best."""

    MALICIOUS = "malicious"
    SUSPICIOUS = "suspicious"
    CLEAN = "clean"
    NOT_FOUND = "not_found"
    ERROR = "error"
    SKIPPED = "skipped"

    @property
    def rank(self) -> int:
        """0 = worst (malicious) ... 5 = skipped; used to pick an indicator's verdict."""
        return list(IntelVerdict).index(self)


class IntelStatus(StrEnum):
    """Outcome of the threat-intelligence stage for one report."""

    DONE = "done"
    DISABLED = "disabled"
    OFFLINE = "offline"
    TLP_BLOCKED = "tlp_blocked"
    NO_API_KEYS = "no_api_keys"
    NO_CANDIDATES = "no_candidates"


class ExitCode(IntEnum):
    """CLI exit codes (PRD FR-43)."""

    OK = 0
    INTERNAL = 1
    USAGE = 2
    TARGET_FAILED = 3
    FAIL_ON_THRESHOLD = 10
    INTERRUPTED = 130
