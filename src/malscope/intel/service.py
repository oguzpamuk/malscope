"""Threat-intelligence stage: look up the important IOCs of a finished report.

Runs in the orchestrator process after the worker has finished (it never
touches sample bytes) and only performs *passive lookups*: hashes, URLs,
domains and IPs are sent to the configured providers, nothing is uploaded and
no URL is submitted for scanning.

Gates (first match wins): ``[intel] enabled = false`` / ``--no-intel`` ->
``disabled``; ``--offline`` -> ``offline``; TLP ``amber+strict`` or ``red``
-> ``tlp_blocked``; no API key for any enabled provider -> ``no_api_keys``;
nothing important to look up -> ``no_candidates``.

Lookups respect a per-report wall-clock budget, the VirusTotal requests per
minute setting and a per-provider circuit breaker: after a rejected key, a
quota error or a transport failure the provider is skipped for the rest of
the run. Rate-limit window and breaker are kept on the service, so they span
every report of a directory scan. Every looked-up indicator is reported, including those no provider
knows (``not_found``).
"""

from __future__ import annotations

import logging
import os
import time
from collections import deque
from collections.abc import Callable, Mapping, MutableMapping, Sequence
from dataclasses import dataclass, field, replace
from typing import Final

from malscope.config.schema import TLP_NO_HASHES, IntelConfig
from malscope.core.enums import IntelStatus, IntelVerdict, Severity
from malscope.core.models import IntelIndicator, IntelResult, Report, ThreatIntel
from malscope.intel.cache import IntelCache, default_cache_path
from malscope.intel.providers import PROVIDERS, Provider, Request, Thresholds
from malscope.intel.select import Candidate, select_candidates
from malscope.safety.secrets import SecretValue
from malscope.safety.text import for_log

__all__ = ["IntelService", "indicator_verdict", "take_intel_keys"]

_log = logging.getLogger(__name__)
_V = IntelVerdict
#: Providers whose answer stops further use of the provider in this run.
_FATAL_NOTES: Final = ("API key rejected", "rate limit or quota exceeded")

#: ``(method, url, headers, body, timeout_s) -> (status, body)``.
Transport = Callable[[str, str, Mapping[str, str], "bytes | None", float], tuple[int, bytes]]


def take_intel_keys(
    environ: MutableMapping[str, str] | None = None, *, use_store: bool = False
) -> dict[str, SecretValue]:
    """Read the provider API keys and delete the variables (SEC-72).

    With ``use_store``, a key missing from the environment is taken from
    ``malscope auth login`` storage (OS credential store or private file).
    Returns ``{env_name: secret}`` for every key found.
    """
    from malscope import credentials

    env = os.environ if environ is None else environ
    by_env = {p.env: p.name for p in credentials.PROVIDERS.values()}
    out: dict[str, SecretValue] = {}
    for name in sorted({p.env for p in PROVIDERS}):
        raw = (env.pop(name, None) or "").strip()
        if raw:
            out[name] = SecretValue(raw, name)
        elif use_store and name in by_env:
            stored, source = credentials.lookup(by_env[name], environ={})
            if stored:
                out[name] = SecretValue(stored, source)
    return out


def indicator_verdict(results: Sequence[IntelResult]) -> IntelVerdict:
    """Worst real answer (malicious > suspicious > clean > not found), else error/skipped."""
    real = [r.verdict for r in results if r.verdict not in (_V.ERROR, _V.SKIPPED)]
    if real:
        return min(real, key=lambda v: v.rank)
    if any(r.verdict is _V.ERROR for r in results):
        return _V.ERROR
    return _V.SKIPPED


def _default_transport(
    method: str, url: str, headers: Mapping[str, str], body: bytes | None, timeout_s: float
) -> tuple[int, bytes]:
    from malscope.scoring.providers.intel_http import https_request

    resp = https_request(method, url, headers, body, timeout_s)
    return resp.status, resp.body


@dataclass
class _ProviderState:
    provider: Provider
    key: SecretValue
    per_minute: int | None = None
    calls: deque[float] = field(default_factory=deque)
    broken: str | None = None


class IntelService:
    """Looks up the important IOCs of a report (see module docstring)."""

    def __init__(
        self,
        config: IntelConfig,
        keys: Mapping[str, SecretValue],
        *,
        transport: Transport | None = None,
        cache: IntelCache | None = None,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
        progress: Callable[[str], None] | None = None,
        blocked_domains: Sequence[str] = (),
    ) -> None:
        """Create the service.

        Args:
            config: ``[intel]`` settings.
            keys: ``{env_name: secret}`` from :func:`take_intel_keys`.
            transport: Injectable HTTP transport (tests); default is the
                verified-TLS stdlib transport in ``scoring/providers``.
            cache: Answer cache; default from ``cache_ttl_hours``.
            clock: Monotonic clock (tests).
            sleep: Sleep function for rate limiting (tests).
            progress: Called with one-line status messages (the CLI prints
                them to stderr).
            blocked_domains: Never looked up (IOC allowlist, internal domains).
        """
        self.config = config
        self._blocked = tuple(blocked_domains)
        self._keys = dict(keys)
        self._transport = transport or _default_transport
        self._cache = cache or IntelCache(
            default_cache_path() if config.cache_ttl_hours > 0 else None,
            config.cache_ttl_hours * 3600.0,
        )
        self._clock = clock
        self._sleep = sleep
        self._progress = progress
        self._thresholds = Thresholds(vt_malicious_min=config.vt_malicious_min)
        #: Provider state (rate-limit window, circuit breaker) shared by every
        #: report of one run, so a directory scan respects the quota as a whole.
        self._states: dict[str, _ProviderState] = {}

    # ------------------------------------------------------------------ gates
    def active_providers(self) -> list[Provider]:
        """Enabled providers that have an API key."""
        return [p for p in PROVIDERS if p.name in self.config.providers and p.env in self._keys]

    def _gate(self, report: Report, *, offline: bool, disabled: bool) -> ThreatIntel | None:
        if disabled or not self.config.enabled:
            return ThreatIntel(IntelStatus.DISABLED, "threat-intelligence lookups are disabled")
        if offline:
            return ThreatIntel(IntelStatus.OFFLINE, "no network access (--offline)")
        if (report.tlp or "") in TLP_NO_HASHES:
            return ThreatIntel(
                IntelStatus.TLP_BLOCKED,
                f"TLP {report.tlp}: indicators are not shared with third parties",
            )
        if not self.active_providers():
            names = sorted({p.env for p in PROVIDERS if p.name in self.config.providers})
            return ThreatIntel(IntelStatus.NO_API_KEYS, "no API key set (" + ", ".join(names) + ")")
        return None

    # ------------------------------------------------------------------ run
    def run(self, report: Report, *, offline: bool = False, disabled: bool = False) -> ThreatIntel:
        """Return the ``ThreatIntel`` section for ``report`` (never raises on provider errors)."""
        gated = self._gate(report, offline=offline, disabled=disabled)
        if gated is not None:
            return gated
        t0 = self._clock()
        cfg = self.config
        candidates, not_selected = select_candidates(
            artifacts=report.artifacts,
            findings=report.findings,
            iocs=report.iocs,
            min_severity=Severity(cfg.min_severity),
            max_hashes=cfg.max_hashes,
            max_network=cfg.max_network,
            query_embedded_hashes=cfg.query_embedded_hashes,
            blocked_domains=self._blocked,
        )
        active = self.active_providers()
        names = tuple(p.name for p in active)
        if not candidates:
            return ThreatIntel(
                IntelStatus.NO_CANDIDATES,
                "no indicator is important enough to look up",
                providers=names,
                not_selected=not_selected,
            )
        states = [self._state(p) for p in active]
        self._announce(candidates, states)
        deadline = t0 + cfg.max_total_s
        indicators: list[IntelIndicator] = []
        for cand in candidates:
            results = [
                self._lookup(state, cand, deadline)
                for state in states
                if cand.kind in state.provider.kinds
            ]
            indicators.append(
                IntelIndicator(
                    kind=cand.kind,
                    value=cand.value,
                    reason=cand.reason,
                    verdict=indicator_verdict(results),
                    results=tuple(results),
                    artifact_id=cand.artifact_id,
                )
            )
        self._cache.save()
        return ThreatIntel(
            IntelStatus.DONE,
            None,
            providers=names,
            indicators=tuple(indicators),
            not_selected=not_selected,
            duration_ms=int((self._clock() - t0) * 1000),
        )

    def provider_problems(self) -> dict[str, str]:
        """``{provider title: reason}`` for providers disabled during this run."""
        return {st.provider.title: st.broken for st in self._states.values() if st.broken}

    # ------------------------------------------------------------------ helpers
    def _state(self, prov: Provider) -> _ProviderState:
        state = self._states.get(prov.name)
        if state is None:
            per_minute = self.config.vt_requests_per_minute if prov.name == "virustotal" else None
            state = _ProviderState(prov, self._keys[prov.env], per_minute)
            self._states[prov.name] = state
        return state

    def _announce(self, candidates: Sequence[Candidate], states: Sequence[_ProviderState]) -> None:
        if self._progress is None:
            return
        vt = next((s for s in states if s.per_minute), None)
        eta = ""
        if vt is not None and vt.per_minute is not None:
            calls = sum(1 for c in candidates if c.kind in vt.provider.kinds)
            if calls > vt.per_minute:
                minutes = (calls - 1) // vt.per_minute
                eta = f"; VirusTotal limit {vt.per_minute}/min, up to ~{minutes} min"
        self._progress(
            f"threat intel: looking up {len(candidates)} indicator(s) with "
            f"{', '.join(s.provider.title for s in states)}{eta}"
        )

    def _wait_rate(self, state: _ProviderState, deadline: float) -> bool:
        """Sleep for the provider's rate limit; False when that would pass the deadline."""
        if state.per_minute is None:
            return True
        now = self._clock()
        while state.calls and now - state.calls[0] >= 60.0:
            state.calls.popleft()
        if len(state.calls) < state.per_minute:
            return True
        wait = 60.0 - (now - state.calls[0]) + 0.5
        if now + wait > deadline:
            return False
        self._sleep(wait)
        state.calls.popleft()
        return True

    def _lookup(self, state: _ProviderState, cand: Candidate, deadline: float) -> IntelResult:
        prov = state.provider
        cached = self._cache.get(prov.name, cand.kind, cand.value)
        if cached is not None:
            return cached
        if state.broken is not None:
            return IntelResult(prov.name, _V.SKIPPED, note=f"provider disabled: {state.broken}")
        if self._clock() >= deadline or not self._wait_rate(state, deadline):
            return IntelResult(prov.name, _V.SKIPPED, note="time budget exhausted")
        request: Request = prov.build(cand.kind, cand.value, state.key.reveal())
        state.calls.append(self._clock())
        timeout = min(self.config.timeout_s, max(1.0, deadline - self._clock()))
        try:
            status, body = self._transport(
                request.method, request.url, request.headers, request.body, timeout
            )
        except TimeoutError:
            state.broken = "timeout"
            return IntelResult(prov.name, _V.ERROR, note="timeout")
        except (ConnectionError, OSError, ValueError) as exc:
            state.broken = "connection failed"
            _log.warning("intel %s: %s", prov.name, for_log(type(exc).__name__))
            return IntelResult(prov.name, _V.ERROR, note="connection failed")
        result = prov.parse(cand.kind, cand.value, status, body, self._thresholds)
        if result.verdict is _V.ERROR and result.note in _FATAL_NOTES:
            state.broken = result.note
        self._cache.put(cand.kind, cand.value, result)
        return result


def attach(report: Report, intel: ThreatIntel) -> Report:
    """Return ``report`` with its ``threat_intel`` section set."""
    return replace(report, threat_intel=intel)
