"""Anthropic Messages API transport (AIS §2.2, ADR-05, team rule 2).

The ``anthropic`` SDK is optional and not required: requests are sent with
the standard library (``urllib.request`` over HTTPS, default TLS verification;
never disabled, SEC-65). The request body is identical to what the SDK would
send:

* ``model``, ``max_tokens``, ``system`` (one text block with
  ``cache_control: ephemeral`` when prompt caching is on), one ``user`` message;
* ``output_config = {"effort": ..., "format": {"type": "json_schema", "schema": ...}}``;
* ``thinking = {"type": "between_tools"}`` only in ``minimal`` mode.

Deliberately **absent**: ``temperature``, ``top_p``, ``top_k`` (400 on
claude-sonnet-5-5), assistant prefill, ``tool_choice``/``tools`` and the
deprecated ``output_format`` (tested).

Transport retries (connection errors, 408/409/429/5xx/529, timeouts) happen
here with exponential backoff and ``retry-after``; content retries (FR-33)
are the service's job. This is the only module that opens network
connections (import-linter contract + TID251 per-line allowance).
"""

from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request  # noqa: TID251 - SEC-65: network allowed only in scoring/providers
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any, Final

from malscope.core.models import TokenUsage
from malscope.safety.proc import proxy_settings
from malscope.safety.secrets import SecretValue, redact_secrets
from malscope.safety.text import for_log
from malscope.scoring.providers.base import (
    ProviderAuthError,
    ProviderBadRequest,
    ProviderError,
    ProviderRateLimited,
    ProviderRefusal,
    ProviderRequest,
    ProviderResponse,
    ProviderTimeout,
    ProviderTruncated,
    ProviderUnavailable,
)

__all__ = [
    "ANTHROPIC_API_URL",
    "ANTHROPIC_VERSION",
    "AnthropicProvider",
    "HttpResponse",
    "Transport",
    "build_request_body",
]

ANTHROPIC_API_URL: Final = "https://api.anthropic.com/v1/messages"
ANTHROPIC_VERSION: Final = "2023-06-01"
_RETRY_STATUS: Final = frozenset({408, 409, 429, 500, 502, 503, 504, 529})
_AUTH_STATUS: Final = frozenset({401, 403})
_BAD_REQUEST_STATUS: Final = frozenset({400, 404, 413, 422})
_MAX_BODY: Final = 4 * 1024 * 1024
_MAX_RETRY_AFTER_S: Final = 20.0
#: Headers carrying credentials: added with ``add_unredirected_header``.
_SECRET_HEADERS: Final = frozenset({"x-api-key", "authorization"})


@dataclass(frozen=True, slots=True)
class HttpResponse:
    """Minimal HTTP response used by the injectable transport."""

    status: int
    headers: Mapping[str, str]
    body: bytes


#: ``(url, headers, body, timeout_s) -> HttpResponse``.
#: Raises ``TimeoutError`` or ``ConnectionError``.
Transport = Callable[[str, Mapping[str, str], bytes, float], HttpResponse]


def _urllib_transport(
    url: str, headers: Mapping[str, str], body: bytes, timeout_s: float
) -> HttpResponse:
    """POST with the standard library; TLS is always verified."""
    if not url.startswith("https://"):
        raise ConnectionError("only https:// endpoints are allowed")
    plain = {k: v for k, v in headers.items() if k.lower() not in _SECRET_HEADERS}
    request = urllib.request.Request(  # noqa: S310, TID251 - https only (checked above)
        url, data=body, headers=plain, method="POST"
    )
    for name, value in headers.items():
        if name.lower() in _SECRET_HEADERS:
            # Never copied to a redirect target (SECBUG-12, defence in depth).
            request.add_unredirected_header(name.capitalize(), value)
    try:
        with _opener().open(request, timeout=timeout_s) as resp:
            data = resp.read(_MAX_BODY + 1)
            return HttpResponse(resp.status, {k.lower(): v for k, v in resp.headers.items()}, data)
    except urllib.error.HTTPError as exc:
        data = exc.read(_MAX_BODY + 1) if exc.fp is not None else b""
        hdrs = {k.lower(): v for k, v in exc.headers.items()} if exc.headers else {}
        return HttpResponse(exc.code, hdrs, data)
    except TimeoutError:
        raise
    except urllib.error.URLError as exc:
        if isinstance(exc.reason, TimeoutError):
            raise TimeoutError("request timed out") from exc
        raise ConnectionError(type(exc.reason).__name__) from exc
    except OSError as exc:
        raise ConnectionError(type(exc).__name__) from exc


class _NoRedirect(urllib.request.HTTPRedirectHandler):  # noqa: TID251 - SEC-65 transport
    """Refuse every redirect (SECBUG-12): a 3xx is returned as an error response.

    ``urllib`` would otherwise re-send the request - including ``x-api-key`` -
    to whatever host (or ``http://`` URL) the ``Location`` header names.
    """

    def redirect_request(
        self,
        req: urllib.request.Request,  # noqa: TID251 - stdlib type
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> None:
        """Never follow."""
        del req, fp, code, msg, headers, newurl
        return None


def _opener() -> urllib.request.OpenerDirector:  # noqa: TID251 - SEC-65 transport
    """HTTPS opener: TLS verified, no redirects, proxies captured before the env scrub."""
    proxies = proxy_settings()
    handlers: list[urllib.request.BaseHandler] = [  # noqa: TID251 - SEC-65 transport
        _NoRedirect(),
        urllib.request.HTTPSHandler(context=ssl.create_default_context()),  # noqa: TID251
    ]
    if proxies is not None:
        handlers.append(
            urllib.request.ProxyHandler(  # noqa: TID251 - SEC-65 transport
                {k: v for k, v in proxies.items() if k != "no"}
            )
        )
    return urllib.request.build_opener(*handlers)  # noqa: TID251 - SEC-65 transport


def build_request_body(
    req: ProviderRequest,
    *,
    model: str,
    effort: str,
    thinking: str,
    prompt_cache: bool,
) -> dict[str, Any]:
    """Build the Messages API request body (no sampling parameters, no prefill)."""
    system_block: dict[str, Any] = {"type": "text", "text": req.system_prompt}
    if prompt_cache:
        system_block["cache_control"] = {"type": "ephemeral"}
    body: dict[str, Any] = {
        "model": model,
        "max_tokens": int(req.max_output_tokens),
        "system": [system_block],
        "messages": [{"role": "user", "content": req.user_message}],
        "output_config": {
            "effort": effort,
            "format": {"type": "json_schema", "schema": req.json_schema},
        },
    }
    if thinking == "minimal" or req.extra.get("thinking") == "minimal":
        body["thinking"] = {"type": "between_tools"}
    return body


class AnthropicProvider:
    """:class:`~malscope.scoring.providers.base.ScoringProvider` for Claude (MVP default)."""

    kind = "anthropic"

    def __init__(
        self,
        api_key: SecretValue,
        *,
        model: str = "claude-sonnet-5-5",
        effort: str = "medium",
        thinking: str = "adaptive",
        prompt_cache: bool = True,
        max_retries: int = 2,
        base_url: str = ANTHROPIC_API_URL,
        transport: Transport | None = None,
        sleep: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        """Create the provider; ``transport``/``sleep``/``clock`` are test seams."""
        if not isinstance(api_key, SecretValue):
            raise ProviderAuthError("API key must be a SecretValue")
        self._key = api_key
        self.model = model
        self.effort = effort
        self.thinking = thinking
        self.prompt_cache = prompt_cache
        self.max_retries = max(0, int(max_retries))
        self.base_url = base_url
        self._transport = transport or _urllib_transport
        self._sleep = sleep
        self._clock = clock

    def _headers(self) -> dict[str, str]:
        return {
            "content-type": "application/json",
            "anthropic-version": ANTHROPIC_VERSION,
            "x-api-key": self._key.reveal(),
            "user-agent": "malscope",
        }

    def _err(self, exc_type: type[ProviderError], text: str) -> ProviderError:
        return exc_type(for_log(redact_secrets(text, self._key.variants()), 200))

    def _send(self, body: bytes, timeout_s: float) -> HttpResponse:
        attempt = 0
        while True:
            try:
                resp = self._transport(self.base_url, self._headers(), body, timeout_s)
            except TimeoutError as exc:
                if attempt >= self.max_retries:
                    raise self._err(ProviderTimeout, "request timed out") from exc
                self._sleep(self._backoff(attempt, None))
            except ConnectionError as exc:
                if attempt >= self.max_retries:
                    raise self._err(ProviderUnavailable, f"connection error: {exc}") from exc
                self._sleep(self._backoff(attempt, None))
            else:
                if resp.status not in _RETRY_STATUS or attempt >= self.max_retries:
                    return resp
                self._sleep(self._backoff(attempt, resp.headers.get("retry-after")))
            attempt += 1

    @staticmethod
    def _backoff(attempt: int, retry_after: str | None) -> float:
        if retry_after:
            try:
                return min(max(float(retry_after), 0.0), _MAX_RETRY_AFTER_S)
            except ValueError:
                pass
        return float(min(0.5 * (2**attempt), 8.0))

    def _raise_for_status(self, resp: HttpResponse) -> None:
        status = resp.status
        if 200 <= status < 300:
            return
        if status in _AUTH_STATUS:
            raise self._err(ProviderAuthError, f"HTTP {status}")
        if status == 429:
            raise self._err(ProviderRateLimited, "HTTP 429")
        if status in _BAD_REQUEST_STATUS:
            raise self._err(ProviderBadRequest, f"HTTP {status}: {_error_type(resp.body)}")
        raise self._err(ProviderUnavailable, f"HTTP {status}")

    def score(self, req: ProviderRequest) -> ProviderResponse:
        """Send one request; raise a :class:`ProviderError` subclass on failure."""
        body = build_request_body(
            req,
            model=self.model,
            effort=self.effort,
            thinking=self.thinking,
            prompt_cache=self.prompt_cache,
        )
        payload = json.dumps(body, ensure_ascii=True).encode("ascii")
        t0 = self._clock()
        resp = self._send(payload, req.timeout_s)
        latency_ms = int((self._clock() - t0) * 1000)
        self._raise_for_status(resp)
        if len(resp.body) > _MAX_BODY:
            raise self._err(ProviderUnavailable, "response too large")
        try:
            msg = json.loads(resp.body)
        except (ValueError, RecursionError) as exc:
            raise self._err(ProviderUnavailable, "response is not JSON") from exc
        if not isinstance(msg, dict):
            raise self._err(ProviderUnavailable, "response is not an object")
        return self._parse(msg, resp, latency_ms)

    def _parse(self, msg: dict[str, Any], resp: HttpResponse, latency_ms: int) -> ProviderResponse:
        stop_reason = msg.get("stop_reason")
        details = msg.get("stop_details")
        if stop_reason == "refusal":
            category = details.get("category") if isinstance(details, dict) else None
            raise self._err(ProviderRefusal, f"refusal ({category or 'unspecified'})")
        if stop_reason in ("max_tokens", "model_context_window_exceeded"):
            raise self._err(ProviderTruncated, str(stop_reason))
        content = msg.get("content")
        text = None
        if isinstance(content, list):
            text = next(
                (
                    b.get("text")
                    for b in content
                    if isinstance(b, dict)
                    and b.get("type") == "text"
                    and isinstance(b.get("text"), str)
                ),
                None,
            )
        if text is None:
            raise self._err(ProviderBadRequest, "no text block in response")
        usage = msg.get("usage") if isinstance(msg.get("usage"), dict) else {}
        assert isinstance(usage, dict)  # noqa: S101 - narrowed above
        return ProviderResponse(
            raw_text=text,
            provider=self.kind,
            model=str(msg.get("model") or self.model),
            stop_reason=str(stop_reason) if stop_reason is not None else None,
            usage=TokenUsage(
                input_tokens=_int(usage.get("input_tokens")),
                output_tokens=_int(usage.get("output_tokens")),
                cache_read_input_tokens=_int(usage.get("cache_read_input_tokens")),
                cache_creation_input_tokens=_int(usage.get("cache_creation_input_tokens")),
            ),
            latency_ms=latency_ms,
            request_id=resp.headers.get("request-id") or _opt_str(msg.get("id")),
            stop_details=details if isinstance(details, dict) else None,
        )


def _int(value: object) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else 0


def _opt_str(value: object) -> str | None:
    return value if isinstance(value, str) else None


def _error_type(body: bytes) -> str:
    try:
        data = json.loads(body)
    except (ValueError, RecursionError):
        return "unknown"
    err = data.get("error") if isinstance(data, dict) else None
    kind = err.get("type") if isinstance(err, dict) else None
    return kind if isinstance(kind, str) else "unknown"
