"""AnthropicProvider: request body (ADR-05), response parsing, error/retry mapping (AIS §9.1).

No network: an injected transport records requests and returns canned responses.
"""

from __future__ import annotations

import json

import pytest

from malscope.core.enums import AIStatus
from malscope.safety.secrets import SecretValue
from malscope.scoring.prompts import load_system_prompt
from malscope.scoring.providers.anthropic import (
    ANTHROPIC_API_URL,
    AnthropicProvider,
    HttpResponse,
    build_request_body,
)
from malscope.scoring.providers.base import (
    ProviderAuthError,
    ProviderBadRequest,
    ProviderRateLimited,
    ProviderRefusal,
    ProviderRequest,
    ProviderTimeout,
    ProviderTruncated,
    ProviderUnavailable,
)
from malscope.scoring.validate import LLM_OUTPUT_SCHEMA

KEY = "sk-ant-TEST-CANARY-abcdef123456"  # secret-scan: allow (test canary)


def _req(**extra):
    return ProviderRequest(
        system_prompt=load_system_prompt(),
        user_message="Score the following sample summary.",
        json_schema=LLM_OUTPUT_SCHEMA,
        prompt_version="malscope-score-v1.0.0",
        max_output_tokens=8000,
        timeout_s=60.0,
        extra=extra,
    )


def _ok_body(text='{"score": 1}', stop="end_turn"):
    return json.dumps(
        {
            "id": "msg_1",
            "model": "claude-sonnet-5-5",
            "stop_reason": stop,
            "content": [
                {"type": "thinking", "thinking": "..."},
                {"type": "text", "text": text},
            ],
            "usage": {"input_tokens": 10, "output_tokens": 5, "cache_read_input_tokens": 3},
        }
    ).encode()


class FakeTransport:
    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = []

    def __call__(self, url, headers, body, timeout):
        self.calls.append((url, dict(headers), json.loads(body), timeout))
        item = self.responses.pop(0)
        if isinstance(item, BaseException):
            raise item
        return item


def _provider(responses, **kw):
    t = FakeTransport(responses)
    sleeps = []
    p = AnthropicProvider(SecretValue(KEY), transport=t, sleep=sleeps.append, **kw)
    return p, t, sleeps


def test_request_body_has_no_sampling_prefill_or_tools():
    p, t, _ = _provider([HttpResponse(200, {"request-id": "req_1"}, _ok_body())])
    resp = p.score(_req())
    url, headers, body, timeout = t.calls[0]
    assert url == ANTHROPIC_API_URL and timeout == 60.0
    for banned in (
        "temperature",
        "top_p",
        "top_k",
        "tool_choice",
        "tools",
        "output_format",
        "thinking",
    ):
        assert banned not in body
    assert body["model"] == "claude-sonnet-5-5" and body["max_tokens"] == 8000
    assert body["output_config"] == {
        "effort": "medium",
        "format": {"type": "json_schema", "schema": LLM_OUTPUT_SCHEMA},
    }
    assert body["system"][0]["cache_control"] == {"type": "ephemeral"}
    assert body["messages"][-1]["role"] == "user" and len(body["messages"]) == 1  # no prefill
    assert headers["x-api-key"] == KEY and headers["anthropic-version"] == "2023-06-01"
    # thinking block first, text second (AIS §10.1 fixture a)
    assert resp.raw_text == '{"score": 1}' and resp.request_id == "req_1"
    assert resp.usage.input_tokens == 10 and resp.usage.cache_read_input_tokens == 3


def test_model_and_options_from_config_and_minimal_thinking():
    body = build_request_body(
        _req(thinking="minimal"),
        model="claude-haiku-5-5",
        effort="low",
        thinking="adaptive",
        prompt_cache=False,
    )
    assert body["model"] == "claude-haiku-5-5" and body["output_config"]["effort"] == "low"
    assert body["thinking"] == {"type": "between_tools"}
    assert "cache_control" not in body["system"][0]


def test_refusal_and_truncation():
    p, _, _ = _provider(
        [
            HttpResponse(
                200,
                {},
                json.dumps(
                    {"stop_reason": "refusal", "stop_details": {"category": "cyber"}, "content": []}
                ).encode(),
            )
        ]
    )
    with pytest.raises(ProviderRefusal) as ei:
        p.score(_req())
    assert ei.value.ai_status is AIStatus.INVALID_RESPONSE and ei.value.reason == "refusal"
    p2, _, _ = _provider([HttpResponse(200, {}, _ok_body(stop="max_tokens"))])
    with pytest.raises(ProviderTruncated):
        p2.score(_req())


@pytest.mark.parametrize(
    ("responses", "exc", "calls"),
    [
        ([HttpResponse(429, {"retry-after": "1"}, b"{}")] * 3, ProviderRateLimited, 3),
        ([HttpResponse(529, {}, b"{}")] * 3, ProviderUnavailable, 3),
        ([HttpResponse(401, {}, b"{}")], ProviderAuthError, 1),
        ([HttpResponse(403, {}, b"{}")], ProviderAuthError, 1),
        (
            [HttpResponse(400, {}, b'{"error":{"type":"invalid_request_error"}}')],
            ProviderBadRequest,
            1,
        ),
        ([ConnectionError("reset")] * 3, ProviderUnavailable, 3),
        ([TimeoutError("t")] * 3, ProviderTimeout, 3),
        ([HttpResponse(200, {}, b"not json")], ProviderUnavailable, 1),
        (
            [
                HttpResponse(
                    200, {}, json.dumps({"content": [], "stop_reason": "end_turn"}).encode()
                )
            ],
            ProviderBadRequest,
            1,
        ),
    ],
)
def test_error_mapping_and_transport_retries(responses, exc, calls):
    p, t, sleeps = _provider(responses)
    with pytest.raises(exc) as ei:
        p.score(_req())
    assert len(t.calls) == calls
    assert KEY not in str(ei.value)
    if responses[0].__class__ is HttpResponse and responses[0].status == 429:
        assert sleeps == [1.0, 1.0]  # retry-after honoured


def test_retry_then_success():
    p, t, sleeps = _provider([HttpResponse(500, {}, b"{}"), HttpResponse(200, {}, _ok_body())])
    assert p.score(_req()).raw_text == '{"score": 1}'
    assert len(t.calls) == 2 and sleeps == [0.5]


def test_requires_secret_value_and_hides_key():
    with pytest.raises(ProviderAuthError):
        AnthropicProvider(KEY)  # type: ignore[arg-type]
    p, _, _ = _provider([])
    assert KEY not in repr(p.__dict__.get("_key"))


def test_default_transport_refuses_plain_http():
    p = AnthropicProvider(
        SecretValue(KEY), base_url="http://api.invalid/v1/messages", max_retries=0
    )
    with pytest.raises(ProviderUnavailable):
        p.score(_req())
