"""``ScoringService``: the ``Scorer`` implementation used by the pipeline (WP-5).

Flow per root (AIS §1, 05_ARCHITECTURE §13):

1. deterministic score (always, from all counted findings);
2. injection scan (pre-redaction);
3. decision table (``decide``) - offline/no-ai/config/key/min-severity/circuit;
4. if the AI is called: redacted, budgeted summary -> fail-closed leak audit ->
   provider call -> strict validation; **one** content retry (FR-33) on
   schema/range/unknown-id errors, timeout or ``max_tokens``; the whole AI
   stage is bounded by ``2 x timeout``; circuit breaker (5 consecutive
   failures -> 5 min; auth error -> rest of the run);
5. final-score policy (ADR-06).

:meth:`ScoringService.score` never raises because of the AI: every problem
becomes an ``AIScoreResult.status`` and the deterministic fallback (FR-35).
"""

from __future__ import annotations

import logging
import time
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Final

from malscope.config.schema import TLP_NO_HASHES, AIConfig, MalscopeConfig, resolve_api_key
from malscope.core.check import CheckMeta
from malscope.core.enums import AIStatus
from malscope.core.models import AIScoreResult, ScoreResult, ScoringResult, TokenUsage
from malscope.safety.secrets import SecretValue
from malscope.safety.text import for_log
from malscope.scoring.api import DEFAULT_SCORER, SCORERS, ScoringInput
from malscope.scoring.decide import AIFlags, decide
from malscope.scoring.deterministic import DeterministicScorer, Weights, load_weights
from malscope.scoring.injection import InjectionReport, scan_findings
from malscope.scoring.policy import (
    LOW_VISIBILITY_CHECKS,
    PolicyInput,
    apply_policy,
    limited_visibility,
)
from malscope.scoring.prompts import load_system_prompt, make_nonce, render_user_message
from malscope.scoring.providers.base import (
    ProviderAuthError,
    ProviderError,
    ProviderRequest,
    ProviderTimeout,
    ProviderTruncated,
    ScoringProvider,
)
from malscope.scoring.providers.fallback import FallbackProvider
from malscope.scoring.redact import Redactor
from malscope.scoring.summary import FindingSummaryBuilder, SummaryResult
from malscope.scoring.validate import LLM_OUTPUT_SCHEMA, ValidationFailure, validate_llm_output

__all__ = ["PROVIDER_NAMES", "ScoringOptions", "ScoringService"]

log = logging.getLogger("malscope.scoring")

PROVIDER_NAMES: Final = ("anthropic", "mock")
CIRCUIT_FAILURES: Final = 5
CIRCUIT_COOLDOWN_S: Final = 300.0
_RETRYABLE_VALIDATION: Final = frozenset({"schema_invalid", "out_of_range", "unknown_finding_id"})

ProviderFactory = Callable[[str, AIConfig, SecretValue | None], ScoringProvider]


@dataclass(frozen=True, slots=True)
class ScoringOptions:
    """Run-time switches that are not part of the TOML config.

    Attributes:
        flags: ``--offline`` / ``--no-ai`` / ``--ai``.
        policy_profile: Override of ``[scoring] policy_profile`` (``prd`` | ``strict``).
        provider: Override of ``ai.provider`` (``--ai-provider``).
        weights_file: Override of ``[scoring] weights_file``.
        debug_payload_path: ``--debug-ai-payload FILE`` (0600, redacted payload).
        home_dirs: Analyst home directories treated as leaks by the final audit.
    """

    flags: AIFlags = field(default_factory=AIFlags)
    policy_profile: str | None = None
    provider: str | None = None
    weights_file: str | None = None
    debug_payload_path: str | None = None
    home_dirs: tuple[str, ...] = ()


def default_provider_factory(name: str, ai: AIConfig, key: SecretValue | None) -> ScoringProvider:
    """Create a provider by name; only reached after the decision table said "call"."""
    if name == "mock":
        from malscope.scoring.providers.mock import MockProvider

        return MockProvider()
    if name == "anthropic":
        if key is None:
            raise ProviderAuthError("no API key")
        from malscope.scoring.providers.anthropic import AnthropicProvider

        return AnthropicProvider(
            key,
            model=ai.model,
            effort=ai.effort,
            thinking=ai.thinking,
            prompt_cache=ai.prompt_cache,
            max_retries=ai.max_retries,
        )
    raise ValueError(f"unknown AI provider {name!r}")


def _add_usage(a: TokenUsage, b: TokenUsage) -> TokenUsage:
    return TokenUsage(
        a.input_tokens + b.input_tokens,
        a.output_tokens + b.output_tokens,
        a.cache_read_input_tokens + b.cache_read_input_tokens,
        a.cache_creation_input_tokens + b.cache_creation_input_tokens,
    )


@dataclass(slots=True)
class _Attempt:
    attempts: int = 0
    latency_ms: int = 0
    usage: TokenUsage = field(default_factory=TokenUsage)
    request_id: str | None = None
    status: AIStatus = AIStatus.UNAVAILABLE
    reason: str | None = None


class ScoringService:
    """Implements :class:`malscope.scoring.api.Scorer` (stateful only for the circuit breaker)."""

    def __init__(
        self,
        config: MalscopeConfig | None = None,
        *,
        options: ScoringOptions | None = None,
        api_key: SecretValue | None = None,
        environ: Mapping[str, str] | None = None,
        provider: ScoringProvider | None = None,
        provider_factory: ProviderFactory | None = None,
        check_metadata: Mapping[str, CheckMeta] | Iterable[CheckMeta] | None = None,
        weights: Weights | None = None,
        clock: Callable[[], float] = time.monotonic,
        nonce_factory: Callable[[], str] | None = None,
    ) -> None:
        """Create the service.

        Args:
            config: Effective configuration (``[ai]``, ``[redaction]``, score overrides).
            options: CLI switches (offline, no-ai, profile, provider override).
            api_key: Key resolved by the CLI (which then removes it from
                ``os.environ``, SEC-72). If ``None``, it is resolved from
                ``environ`` (default ``os.environ``) per ADR-04.
            environ: Environment used only for key resolution when ``api_key`` is None.
            provider: Ready provider instance (tests); bypasses the factory.
            provider_factory: Custom factory ``(name, ai_config, key) -> provider``.
            check_metadata: ``CheckMeta`` objects (or ``{id: meta}``) for
                ``score_points`` (ADR-18 source 2).
            weights: Deterministic weights (default: packaged / ``weights_file``).
            clock: Monotonic clock (tests).
            nonce_factory: Nonce generator (tests).
        """
        self.config = config or MalscopeConfig()
        self.options = options or ScoringOptions()
        if api_key is None:
            raw, source = resolve_api_key(self.config.ai, environ)
            api_key = SecretValue(raw, source) if raw else None
        self._key = api_key
        self._provider = provider
        self._factory = provider_factory or default_provider_factory
        metas: Iterable[CheckMeta]
        if check_metadata is None:
            metas = ()
        elif isinstance(check_metadata, Mapping):
            metas = check_metadata.values()
        else:
            metas = check_metadata
        self.deterministic = DeterministicScorer(
            weights or load_weights(self.options.weights_file or self.config.weights_file or None),
            check_points=self.config.score_overrides,
            critical_floor=self.config.ai.critical_floor,
        )
        self.set_check_metadata(metas)
        self.fallback = FallbackProvider()
        self._clock = clock
        self._nonce = nonce_factory
        self._failures = 0
        self._circuit_until = 0.0
        self.last_summary: SummaryResult | None = None
        self.last_injection: InjectionReport | None = None

    def set_check_metadata(self, metas: Iterable[CheckMeta]) -> None:
        """Register ``CheckSpec.score_points`` (ADR-18 source 2).

        The pipeline calls this with the metadata it received from the worker
        (no check module is imported in the orchestrator).
        """
        points = {m.id: float(m.score_points) for m in metas if m.score_points is not None}
        self.deterministic.spec_points = points

    # ------------------------------------------------------------------ #
    @property
    def policy_profile(self) -> str:
        """Effective policy profile (option > ``[scoring] policy_profile``)."""
        return self.options.policy_profile or self.config.policy_profile or "prd"

    @property
    def provider_name(self) -> str:
        """Effective provider name (``--ai-provider`` > ``ai.provider``)."""
        return self.options.provider or self.config.ai.provider

    @property
    def has_key(self) -> bool:
        """True if a key is available (the mock provider needs none: no network)."""
        return self._key is not None or self.provider_name == "mock" or self._provider is not None

    @property
    def tlp(self) -> str:
        """Effective TLP of the case (``[report] tlp`` / ``--tlp``; SEC-60, SECBUG-11)."""
        return self.config.report.tlp

    def circuit_open(self) -> bool:
        """True while the circuit breaker blocks AI calls."""
        return self._clock() < self._circuit_until

    def score(self, inp: ScoringInput) -> ScoringResult:
        """Compute deterministic + AI score and apply the final policy (never raises for AI)."""
        det = self.deterministic.score(
            inp.findings, inp.check_stats, analysis_incomplete=inp.analysis_incomplete
        )
        injection = scan_findings(
            inp.findings,
            extra_texts=(inp.root.name_display, *(n.path for n in inp.tree)),
        )
        self.last_injection = injection
        self.last_summary = None
        decision = decide(
            self.config.ai,
            self.options.flags,
            has_key=self.has_key,
            findings=inp.findings,
            circuit_open=self.circuit_open(),
            tlp=self.tlp,
        )
        if decision.call:
            try:
                ai = self._run_ai(inp, det, injection)
            except Exception as exc:
                log.error("AI stage failed: %s", for_log(type(exc).__name__))
                ai = self._fallback(det, inp, AIStatus.UNAVAILABLE, "internal_error")
        else:
            if decision.warn:
                log.warning("AI not used: %s; deterministic score used", decision.reason)
            ai = self._fallback(det, inp, decision.status, decision.reason)
        result = apply_policy(
            PolicyInput(
                deterministic=det,
                ai=ai,
                findings=inp.findings,
                injection_detected=injection.detected,
                analysis_incomplete=inp.analysis_incomplete,
                limited_visibility=limited_visibility(inp.check_stats.skipped_by_reason)
                or any(f.counts and f.check_id in LOW_VISIBILITY_CHECKS for f in inp.findings),
                profile=self.policy_profile,
                critical_floor=self.config.ai.critical_floor,
                divergence_threshold=self.config.ai.divergence_threshold,
            )
        )
        return _with_scope_note(result)

    # ------------------------------------------------------------------ #
    def _fallback(
        self,
        det: ScoreResult,
        inp: ScoringInput,
        status: AIStatus,
        reason: str | None,
        *,
        attempt: _Attempt | None = None,
        summary: SummaryResult | None = None,
        flags: tuple[str, ...] = (),
    ) -> AIScoreResult:
        att = attempt or _Attempt()
        return self.fallback.build(
            det,
            inp.check_stats,
            status=status,
            reason=reason,
            prompt_version=self.config.ai.prompt_version,
            attempts=att.attempts,
            latency_ms=att.latency_ms,
            usage=att.usage,
            request_id=att.request_id,
            payload_sha256=summary.sha256 if summary else None,
            payload_bytes=summary.size_bytes if summary else 0,
            findings_sent=len(summary.sent_ids) if summary else 0,
            findings_omitted=summary.omitted_count if summary else 0,
            redactions=dict(summary.redactions) if summary else None,
            flags=flags,
        )

    def _get_provider(self) -> ScoringProvider:
        if self._provider is None:
            self._provider = self._factory(self.provider_name, self.config.ai, self._key)
        return self._provider

    def _write_debug_payload(self, summary: SummaryResult) -> None:
        path = self.options.debug_payload_path
        if not path:
            return
        from malscope.reporting.writer import write_private_text

        header = "# malscope redacted AI payload; may still be sensitive. Do not render.\n"
        try:
            write_private_text(Path(path), header + summary.summary_json + "\n")
        except OSError as exc:
            log.error("cannot write debug payload: %s", for_log(type(exc).__name__))

    def _record_failure(self, auth: bool = False) -> None:
        self._failures += 1
        if auth:
            self._circuit_until = float("inf")
        elif self._failures >= CIRCUIT_FAILURES:
            self._circuit_until = self._clock() + CIRCUIT_COOLDOWN_S
            self._failures = 0

    def _run_ai(self, inp: ScoringInput, det: ScoreResult, inj: InjectionReport) -> AIScoreResult:
        ai_cfg = self.config.ai
        if self.tlp in TLP_NO_HASHES and ai_cfg.send_hashes:
            ai_cfg = replace(ai_cfg, send_hashes=False)  # TLP:AMBER+STRICT/RED (SECBUG-11)
        secrets = self._key.variants() if self._key is not None else ()
        homes = self.options.home_dirs or _default_home_dirs()
        redactor = Redactor(self.config.redaction, extra_secrets=secrets, home_dirs=homes)
        summary = FindingSummaryBuilder(ai_cfg, redactor).build(inp, det, inj)
        self.last_summary = summary
        if summary.leaks:
            log.error("redaction audit failed (%s); AI call cancelled", ",".join(summary.leaks))
            return self._fallback(
                det, inp, AIStatus.REDACTION_FAILED, "redaction_failed", summary=summary
            )
        if summary.over_budget:
            return self._fallback(
                det, inp, AIStatus.DISABLED, "payload_over_budget", summary=summary
            )
        self._write_debug_payload(summary)
        try:
            provider = self._get_provider()
        except ProviderError as exc:
            self._record_failure(auth=isinstance(exc, ProviderAuthError))
            return self._fallback(det, inp, exc.ai_status, exc.reason, summary=summary)
        return self._call_with_retry(provider, inp, det, summary)

    def _call_with_retry(
        self,
        provider: ScoringProvider,
        inp: ScoringInput,
        det: ScoreResult,
        summary: SummaryResult,
    ) -> AIScoreResult:
        ai_cfg = self.config.ai
        system_prompt = load_system_prompt(ai_cfg.prompt_version)
        nonce = make_nonce(summary.summary_json, self._nonce)
        deadline = self._clock() + 2 * ai_cfg.timeout_s
        att = _Attempt()
        retry_reason: str | None = None
        max_tokens = ai_cfg.max_output_tokens
        extra: dict[str, str] = {}
        while att.attempts < 2:
            remaining = deadline - self._clock()
            if remaining <= 0:
                att.status, att.reason = AIStatus.TIMEOUT, "timeout"
                break
            att.attempts += 1
            req = ProviderRequest(
                system_prompt=system_prompt,
                user_message=render_user_message(
                    summary.summary_json,
                    nonce,
                    version=ai_cfg.prompt_version,
                    retry_reason=retry_reason,
                ),
                json_schema=LLM_OUTPUT_SCHEMA,
                prompt_version=ai_cfg.prompt_version,
                max_output_tokens=max_tokens,
                timeout_s=min(ai_cfg.timeout_s, remaining),
                extra=dict(extra),
            )
            t0 = self._clock()
            try:
                resp = provider.score(req)
            except ProviderTruncated as exc:
                att.status, att.reason = exc.ai_status, exc.reason
                retry_reason, max_tokens = "max_tokens", int(max_tokens * 1.5)
                extra = {"thinking": "minimal"}
                continue
            except ProviderTimeout as exc:
                att.status, att.reason = exc.ai_status, exc.reason
                retry_reason = "timeout"
                continue
            except ProviderError as exc:
                att.status, att.reason = exc.ai_status, exc.reason
                att.latency_ms += int((self._clock() - t0) * 1000)
                self._record_failure(auth=isinstance(exc, ProviderAuthError))
                return self._fallback(
                    det, inp, att.status, att.reason, attempt=att, summary=summary
                )
            except Exception as exc:
                att.status, att.reason = (
                    AIStatus.UNAVAILABLE,
                    f"provider_exception:{type(exc).__name__}",
                )
                self._record_failure()
                return self._fallback(
                    det, inp, att.status, att.reason, attempt=att, summary=summary
                )
            att.latency_ms += resp.latency_ms
            att.usage = _add_usage(att.usage, resp.usage)
            att.request_id = resp.request_id or att.request_id
            try:
                valid = validate_llm_output(
                    resp.raw_text, summary.sent_ids, system_prompt=system_prompt
                )
            except ValidationFailure as vf:
                att.status, att.reason = AIStatus.INVALID_RESPONSE, vf.reason
                retry_reason = vf.reason if vf.reason in _RETRYABLE_VALIDATION else "schema_invalid"
                continue
            self._failures = 0
            return AIScoreResult(
                status=AIStatus.OK,
                provider=resp.provider,
                model=resp.model,
                prompt_version=ai_cfg.prompt_version,
                score=valid.score,
                verdict=valid.verdict,
                confidence=valid.confidence,
                rationale=valid.rationale,
                key_findings=valid.key_findings,
                recommended_actions=valid.recommended_actions,
                limitations=valid.limitations,
                injection_observed=valid.injection_observed,
                attempts=att.attempts,
                latency_ms=att.latency_ms,
                request_id=att.request_id,
                usage=att.usage,
                payload_sha256=summary.sha256,
                payload_bytes=summary.size_bytes,
                findings_sent=len(summary.sent_ids),
                findings_omitted=summary.omitted_count,
                redactions=dict(summary.redactions),
                flags=tuple(sorted({*valid.flags, *summary.flags})),
            )
        self._record_failure()
        return self._fallback(
            det,
            inp,
            att.status,
            att.reason,
            attempt=att,
            summary=summary,
            flags=(f"attempted_provider:{provider.kind}",),
        )


#: Mandatory note for a final score below 20 (AIS §5.3): static analysis
#: cannot prove a file harmless.
SCOPE_NOTE: Final = "Within static analysis scope"


def _with_scope_note(result: ScoringResult) -> ScoringResult:
    """Ensure an AI answer carries :data:`SCOPE_NOTE` when the *final* score is below 20."""
    ai = result.ai
    if result.final_score >= 20 or ai.status is not AIStatus.OK:
        return result
    if any(SCOPE_NOTE.lower() in lim.lower() for lim in ai.limitations):
        return result
    limitations = (SCOPE_NOTE, *ai.limitations[:4])  # keep the model's first four notes
    flags = tuple(sorted({*ai.flags, "scope_note_added"}))
    return replace(result, ai=replace(ai, limitations=limitations, flags=flags))


def _default_home_dirs() -> tuple[str, ...]:
    """Analyst home directory (only if it names a user, e.g. ``/home/alice``)."""
    home = str(Path("~").expanduser())
    parts = Path(home).parts
    if len(parts) >= 3 and parts[-2].lower() in ("home", "users"):
        return (home,)
    return ()


def _default_factory(config: MalscopeConfig) -> ScoringService:
    """``SCORERS["default"]``: service with key resolution from ``os.environ`` (ADR-04)."""
    return ScoringService(config)


if DEFAULT_SCORER not in SCORERS.names():
    SCORERS.add(DEFAULT_SCORER, _default_factory)
