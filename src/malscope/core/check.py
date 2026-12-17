"""Check plugin API (FR-16, NFR-10).

A check is a pure function decorated with :func:`check`::

    @check(
        id="PE-005",
        slug="PE.SECTION.RWX",
        title="RWX section",
        ...
        models=(PE,),
    )
    def pe_rwx_section(ctx: CheckContext) -> CheckOutcome:
        ...

The decorator validates the spec and registers it in the default registry.
A check never parses bytes itself (FR-22), never touches the filesystem or the
network, and never raises for expected conditions: it returns an outcome.
"""

from __future__ import annotations

import re
import sys
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field, replace
from typing import Any, Final, TypeAlias

from malscope.core.context import CheckContext, CorrelationContext
from malscope.core.deps import OPTIONAL_PACKAGES
from malscope.core.enums import (
    CheckScope,
    CheckStatus,
    Priority,
    ScoreCategory,
    Severity,
    SkipReason,
)
from malscope.core.errors import CheckDefinitionError
from malscope.core.filetypes import FileType, resolve_applies_to
from malscope.core.ids import CHECK_ID_RE, CHECK_SLUG_RE
from malscope.core.modelkeys import ModelKey
from malscope.core.models import FindingDraft

__all__ = [
    "ArtifactCheckFn",
    "CheckFn",
    "CheckMeta",
    "CheckOutcome",
    "CheckSpec",
    "CorrelationCheckFn",
    "RegisteredCheck",
    "check",
    "docstring_notes",
]

ArtifactCheckFn: TypeAlias = Callable[[CheckContext], "CheckOutcome"]
CorrelationCheckFn: TypeAlias = Callable[[CorrelationContext], "CheckOutcome"]
CheckFn: TypeAlias = ArtifactCheckFn | CorrelationCheckFn


@dataclass(frozen=True, slots=True)
class CheckSpec:
    """Static metadata of a check (FR-16 + catalog 3.1). Immutable and JSON-safe.

    Attributes:
        id: Short catalog id ``FAM-NNN`` (ADR-01).
        title: Short English title.
        description: English rationale incl. CL reference.
        applies_to: Type tokens (``*``, groups, type ids, ``!exclusions``).
        default_severity: Base severity (catalog "Krit.").
        score_category: Deterministic score category.
        checklist_ref: Reference-list section(s), e.g. ``"4.1"`` (FR-24).
        recommendation: Next step for the analyst (FR-25).
        slug: Optional readable alias ``PE.SECTION.RWX`` (ADR-01).
        attack: ATT&CK technique ids.
        requires: Optional packages (keys of ``deps.OPTIONAL_PACKAGES``).
        models: Parsed models the check needs; resolved before ``run``.
        version: Semantic version, bumped on logic change.
        score_points: Base points (overrides severity default; AIS 7.1).
        rule_ref: ``weights.toml`` rule key (alternative source of points).
        dedup_key: Score dedup group (catalog 9.3).
        suppresses: Generic check ids this check suppresses on equal evidence (catalog 5.3).
        priority: ``mvp`` or ``next``; ``next`` checks are not registered by default.
        scope: ``artifact`` (worker) or ``correlation`` (CMB, orchestrator).
        root_only: Applicable only to the root artifact (chain-scope CMB).
        timeout_s: Optional per-check timeout override (default: Limits.check_timeout_s).
        references: Extra references (URLs are stored, never fetched).
        tags: Extra tags (score category and family are added automatically).
        params: Default tunable thresholds (overridable via config, FR-45).
        severity_rationale: Why the base severity was chosen (catalog 1 principle 5);
            ``None`` = taken from the module docstring ("Why:"/"Severity:") at registration.
        fp_note: Known false-positive sources (catalog 1 principle 5); ``None`` = taken
            from the module docstring ("FP:") at registration.
        requires_settings: ``ScanSettings`` attributes that must be non-empty for the
            check to apply (e.g. ``yara_rule_dirs``); otherwise ``not_applicable``
            before any ``requires`` package test (ANL-16).
    """

    id: str
    title: str
    description: str
    applies_to: tuple[str, ...]
    default_severity: Severity
    score_category: ScoreCategory
    checklist_ref: str
    recommendation: str
    slug: str | None = None
    attack: tuple[str, ...] = ()
    requires: tuple[str, ...] = ()
    models: tuple[ModelKey[Any], ...] = ()
    version: str = "1.0.0"
    score_points: float | None = None
    rule_ref: str | None = None
    dedup_key: str | None = None
    suppresses: tuple[str, ...] = ()
    priority: Priority = Priority.MVP
    scope: CheckScope = CheckScope.ARTIFACT
    root_only: bool = False
    timeout_s: float | None = None
    references: tuple[str, ...] = ()
    tags: tuple[str, ...] = ()
    params: Mapping[str, object] = field(default_factory=dict)
    severity_rationale: str | None = None
    fp_note: str | None = None
    requires_settings: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        self.validate()

    @property
    def family(self) -> str:
        """Family prefix (``PE``, ``GEN`` ...)."""
        return self.id.split("-", 1)[0]

    @property
    def types(self) -> frozenset[FileType]:
        """Resolved set of applicable real types."""
        return resolve_applies_to(self.applies_to)

    def applies(self, real_type: FileType, *, is_root: bool) -> bool:
        """Return True if the check is applicable to an artifact (static rule)."""
        if self.root_only and not is_root:
            return False
        return real_type in self.types

    def validate(self) -> None:
        """Validate catalog contract rules.

        Raises:
            CheckDefinitionError: On any violation.
        """
        problems = self._identity_problems() + self._wiring_problems()
        if problems:
            raise CheckDefinitionError(f"{self.id}: " + "; ".join(problems))

    def _identity_problems(self) -> list[str]:
        problems: list[str] = []
        if not CHECK_ID_RE.match(self.id):
            problems.append(f"id {self.id!r} must match FAM-NNN")
        if self.slug is not None and not CHECK_SLUG_RE.match(self.slug):
            problems.append(f"slug {self.slug!r} must look like PE.SECTION.RWX")
        if not self.title or len(self.title) > 120:
            problems.append("title must be 1..120 chars")
        if not self.description or not self.recommendation or not self.checklist_ref:
            problems.append("description, recommendation and checklist_ref are mandatory")
        return problems

    def _wiring_problems(self) -> list[str]:
        problems: list[str] = []
        try:
            if not resolve_applies_to(self.applies_to):
                problems.append("applies_to resolves to no type")
        except ValueError as exc:
            problems.append(str(exc))
        unknown = [p for p in self.requires if p not in OPTIONAL_PACKAGES]
        if unknown:
            problems.append(f"unknown optional packages {unknown}")
        if self.scope is CheckScope.CORRELATION and (self.models or self.requires):
            problems.append("correlation checks cannot require models or packages")
        if any(not CHECK_ID_RE.match(s) for s in self.suppresses):
            problems.append("suppresses must contain check ids")
        return problems


@dataclass(frozen=True, slots=True)
class CheckMeta:
    """JSON-safe projection of :class:`CheckSpec`.

    Crosses IPC; used by the orchestrator, reporters and ``malscope checks
    list`` without importing artifact-check modules (SEC-81).
    """

    id: str
    title: str
    description: str
    recommendation: str
    types: tuple[str, ...]
    default_severity: Severity
    score_category: ScoreCategory
    checklist_ref: str
    version: str
    scope: CheckScope
    priority: Priority
    root_only: bool
    slug: str | None = None
    attack: tuple[str, ...] = ()
    requires: tuple[str, ...] = ()
    models: tuple[str, ...] = ()
    score_points: float | None = None
    rule_ref: str | None = None
    dedup_key: str | None = None
    suppresses: tuple[str, ...] = ()
    references: tuple[str, ...] = ()
    tags: tuple[str, ...] = ()
    severity_rationale: str | None = None
    fp_note: str | None = None

    @classmethod
    def from_spec(cls, spec: CheckSpec) -> CheckMeta:
        """Project a spec (resolves ``applies_to`` into sorted type ids)."""
        return cls(
            id=spec.id,
            title=spec.title,
            description=spec.description,
            recommendation=spec.recommendation,
            types=tuple(sorted(t.value for t in spec.types)),
            default_severity=spec.default_severity,
            score_category=spec.score_category,
            checklist_ref=spec.checklist_ref,
            version=spec.version,
            scope=spec.scope,
            priority=spec.priority,
            root_only=spec.root_only,
            slug=spec.slug,
            attack=spec.attack,
            requires=spec.requires,
            models=tuple(k.name for k in spec.models),
            score_points=spec.score_points,
            rule_ref=spec.rule_ref,
            dedup_key=spec.dedup_key,
            suppresses=spec.suppresses,
            references=spec.references,
            tags=spec.tags,
            severity_rationale=spec.severity_rationale,
            fp_note=spec.fp_note,
        )


@dataclass(frozen=True, slots=True)
class CheckOutcome:
    """Result returned by a check function.

    ``error`` is never returned by checks: the engine produces it from
    exceptions. Use the constructors instead of instantiating directly.
    """

    status: CheckStatus
    drafts: tuple[FindingDraft, ...] = ()
    skip_reason: SkipReason | None = None
    detail: str | None = None
    metrics: Mapping[str, int] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.status is CheckStatus.ERROR:
            raise ValueError("checks must not return ERROR; raise instead")
        if (self.status is CheckStatus.HIT) != bool(self.drafts):
            raise ValueError("HIT requires drafts and only HIT may carry drafts")
        if (self.status is CheckStatus.SKIPPED) != (self.skip_reason is not None):
            raise ValueError("skip_reason is required iff status is SKIPPED")

    @classmethod
    def passed(cls, **metrics: int) -> CheckOutcome:
        """Check ran and found nothing."""
        return cls(CheckStatus.PASSED, metrics=metrics)

    @classmethod
    def hit(cls, *drafts: FindingDraft, **metrics: int) -> CheckOutcome:
        """Check ran and produced findings (normally exactly one draft, ADR-02)."""
        return cls(CheckStatus.HIT, drafts=drafts, metrics=metrics)

    @classmethod
    def from_drafts(cls, drafts: Iterable[FindingDraft], **metrics: int) -> CheckOutcome:
        """Return ``hit`` if ``drafts`` is non-empty, else ``passed``."""
        items = tuple(drafts)
        return cls.hit(*items, **metrics) if items else cls.passed(**metrics)

    @classmethod
    def skipped(cls, reason: SkipReason, detail: str | None = None) -> CheckOutcome:
        """Applicable but not run (e.g. ``encrypted``)."""
        return cls(CheckStatus.SKIPPED, skip_reason=reason, detail=detail)

    @classmethod
    def not_applicable(cls, detail: str) -> CheckOutcome:
        """Dynamic non-applicability (e.g. resource-only DLL for PE-006)."""
        return cls(CheckStatus.NOT_APPLICABLE, detail=detail)


@dataclass(frozen=True, slots=True)
class RegisteredCheck:
    """A spec bound to its implementation; ``module`` is used for diagnostics."""

    spec: CheckSpec
    fn: CheckFn
    module: str

    def run_artifact(self, ctx: CheckContext) -> CheckOutcome:
        """Invoke an artifact-scope check."""
        if self.spec.scope is not CheckScope.ARTIFACT:
            raise TypeError(f"{self.spec.id} is not an artifact check")
        return self.fn(ctx)  # type: ignore[arg-type]

    def run_correlation(self, ctx: CorrelationContext) -> CheckOutcome:
        """Invoke a correlation-scope check."""
        if self.spec.scope is not CheckScope.CORRELATION:
            raise TypeError(f"{self.spec.id} is not a correlation check")
        return self.fn(ctx)  # type: ignore[arg-type]


_DOC_SECTION_RE: Final = re.compile(
    r"^(What/why|Why|Severity|FP):[ \t]*(.*?)(?=^\S[^\n]*:[ \t]|\Z)", re.M | re.S
)
_DOC_TEXT_MAX: Final = 600


def docstring_notes(doc: str | None) -> tuple[str | None, str | None]:
    """Extract ``(severity_rationale, fp_note)`` from a check module docstring.

    The team rule (TEAM_RULES) requires every check module docstring to
    carry "Why"/"Severity"/"FP" sections; they are surfaced in reports (ANL-21).
    """
    if not doc:
        return None, None
    sections: dict[str, str] = {}
    for m in _DOC_SECTION_RE.finditer(doc):
        text = " ".join(m.group(2).replace("``", "`").split())
        if text:
            sections.setdefault(m.group(1), text[:_DOC_TEXT_MAX])
    severity = sections.get("Severity")
    why = sections.get("Why") or sections.get("What/why")
    rationale = None
    if severity and why and len(severity) < 40:
        rationale = f"{severity.rstrip('.')} - {why}"
    elif severity:
        rationale = severity
    elif why:
        rationale = why
    return rationale, sections.get("FP")


def _with_docstring_notes(spec: CheckSpec, fn: Callable[..., CheckOutcome]) -> CheckSpec:
    if spec.severity_rationale is not None and spec.fp_note is not None:
        return spec
    module = sys.modules.get(fn.__module__)
    rationale, fp_note = docstring_notes(getattr(module, "__doc__", None))
    return replace(
        spec,
        severity_rationale=spec.severity_rationale or rationale,
        fp_note=spec.fp_note or fp_note,
    )


def check(
    *,
    registry: Any = None,
    **spec_fields: Any,
) -> Callable[[Callable[..., CheckOutcome]], Callable[..., CheckOutcome]]:
    """Decorator: build a :class:`CheckSpec` from ``spec_fields`` and register ``fn``.

    Args:
        registry: Target registry (default: ``registry.DEFAULT_REGISTRY``).
            Tests pass a fresh :class:`~malscope.core.registry.CheckRegistry`.
        **spec_fields: :class:`CheckSpec` fields. Lists are converted to tuples.

    Returns:
        The undecorated function (so it stays directly unit-testable); the
        spec is attached as ``fn.__malscope_spec__``.
    """
    normalized: dict[str, Any] = {
        k: tuple(v) if isinstance(v, list) else v for k, v in spec_fields.items()
    }
    spec = CheckSpec(**normalized)

    def decorator(fn: Callable[..., CheckOutcome]) -> Callable[..., CheckOutcome]:
        from malscope.core.registry import DEFAULT_REGISTRY

        nonlocal spec
        spec = _with_docstring_notes(spec, fn)
        target = registry if registry is not None else DEFAULT_REGISTRY
        target.register(RegisteredCheck(spec=spec, fn=fn, module=fn.__module__))
        fn.__malscope_spec__ = spec  # type: ignore[attr-defined]
        return fn

    return decorator
