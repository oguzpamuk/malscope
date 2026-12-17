"""AI scoring provider interface (AIS section 2, ADR-04/05) - implemented by WP-5.

Providers are transport only: validation, retry (FR-33), floor and fallback
live in ``scoring.service``. The ``bytes`` type never appears in requests (AIS 3.1).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Protocol, runtime_checkable

from malscope.core.enums import AIStatus
from malscope.core.models import TokenUsage

__all__ = [
    "ProviderAuthError",
    "ProviderBadRequest",
    "ProviderError",
    "ProviderRateLimited",
    "ProviderRefusal",
    "ProviderRequest",
    "ProviderResponse",
    "ProviderTimeout",
    "ProviderTruncated",
    "ProviderUnavailable",
    "ScoringProvider",
]


@dataclass(frozen=True, slots=True)
class ProviderRequest:
    """The only data that reaches an LLM. No sampling parameters (ADR-05)."""

    system_prompt: str
    user_message: str
    json_schema: dict[str, Any]
    prompt_version: str
    max_output_tokens: int
    timeout_s: float
    extra: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class ProviderResponse:
    """Raw provider answer, not yet validated."""

    raw_text: str
    provider: str
    model: str
    stop_reason: str | None
    usage: TokenUsage
    latency_ms: int
    request_id: str | None = None
    stop_details: dict[str, Any] | None = None


class ProviderError(Exception):
    """Base provider failure carrying the report status and a detailed reason."""

    ai_status: AIStatus = AIStatus.UNAVAILABLE
    reason: str = "provider_error"


class ProviderUnavailable(ProviderError):
    """Connection error or 5xx."""

    reason = "unavailable"


class ProviderTimeout(ProviderError):
    """Request timed out."""

    ai_status = AIStatus.TIMEOUT
    reason = "timeout"


class ProviderRateLimited(ProviderError):
    """HTTP 429 after SDK retries."""

    reason = "rate_limited"


class ProviderAuthError(ProviderError):
    """401/403 or missing key; opens the circuit for the run."""

    reason = "auth_error"


class ProviderBadRequest(ProviderError):
    """400/404/413: configuration or code bug."""

    reason = "bad_request"


class ProviderRefusal(ProviderError):
    """``stop_reason == refusal``."""

    ai_status = AIStatus.INVALID_RESPONSE
    reason = "refusal"


class ProviderTruncated(ProviderError):
    """``max_tokens`` / context window exceeded."""

    ai_status = AIStatus.INVALID_RESPONSE
    reason = "max_tokens"


@runtime_checkable
class ScoringProvider(Protocol):
    """Synchronous LLM transport (AnthropicProvider, MockProvider ...)."""

    kind: str
    model: str

    def score(self, req: ProviderRequest) -> ProviderResponse:
        """Send one request; raise a :class:`ProviderError` subclass on failure."""
        ...
