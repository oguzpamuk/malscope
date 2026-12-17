"""Offline mock provider (AIS §2.3/§10.1, FR-36). No network access.

Two modes:

* **scripted** (tests): a list of answers (raw JSON text, a ready
  :class:`ProviderResponse` or an exception instance) returned in order;
  every request is recorded in :attr:`MockProvider.requests`.
* **echo** (``--ai-provider mock``): answers with a valid JSON object derived
  from the payload itself (deterministic score, first finding ids), useful
  for demos and integration tests without a key.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Iterable
from typing import Any, Final

from malscope.core.models import TokenUsage
from malscope.scoring.providers.base import (
    ProviderRequest,
    ProviderResponse,
    ProviderUnavailable,
)

__all__ = ["MockProvider", "extract_summary", "mock_answer"]

ScriptItem = str | ProviderResponse | BaseException
_BLOCK_RE: Final = re.compile(
    r'<findings_json id="([0-9a-f]+)">\n(.*)\n</findings_json id="\1">', re.DOTALL
)


def extract_summary(user_message: str) -> dict[str, Any] | None:
    """Return the JSON summary embedded in a user message (``None`` if absent)."""
    m = _BLOCK_RE.search(user_message)
    if m is None:
        return None
    try:
        data = json.loads(m.group(2))
    except ValueError:
        return None
    return data if isinstance(data, dict) else None


def mock_answer(
    score: int = 50,
    verdict: str = "suspicious",
    confidence: str = "moderate",
    *,
    rationale: str = "Mock rationale.",
    key_findings: Iterable[dict[str, str]] = (),
    recommended_actions: Iterable[str] = ("Gather context",),
    limitations: Iterable[str] = (),
    injection_observed: bool = False,
    **extra: Any,
) -> str:
    """Return a schema-shaped JSON answer (``extra`` adds unknown keys for tests)."""
    doc: dict[str, Any] = {
        "score": score,
        "verdict": verdict,
        "confidence": confidence,
        "rationale": rationale,
        "key_findings": list(key_findings),
        "recommended_actions": list(recommended_actions),
        "limitations": list(limitations),
        "injection_observed": injection_observed,
    }
    doc.update(extra)
    return json.dumps(doc)


def _echo(req: ProviderRequest) -> str:
    summary = extract_summary(req.user_message) or {}
    det = summary.get("deterministic") or {}
    score = det.get("score", 50) if isinstance(det, dict) else 50
    score = score if isinstance(score, int) and 0 <= score <= 100 else 50
    findings = summary.get("findings") or []
    ids = [f["id"] for f in findings if isinstance(f, dict) and isinstance(f.get("id"), str)]
    verdict = "malicious" if score >= 70 else "suspicious" if score >= 20 else "likely_benign"
    markers = summary.get("injection_markers") or {}
    limitations = ["Mock provider: no model was consulted"]
    if score < 20:
        limitations.append("Within static analysis scope")
    return mock_answer(
        score,
        verdict,
        "moderate",
        rationale="Mock provider echoed the deterministic baseline"
        + (f"; top finding {ids[0]}." if ids else "."),
        key_findings=[
            {
                "id": i,
                "direction": "increases_risk",
                "weight": "moderate",
                "contribution": "Listed by the pipeline.",
            }
            for i in ids[:3]
        ],
        limitations=limitations,
        injection_observed=bool(markers.get("detected")) if isinstance(markers, dict) else False,
    )


class MockProvider:
    """Scripted or echoing provider implementing ``ScoringProvider``."""

    kind = "mock"

    def __init__(
        self,
        script: Iterable[ScriptItem] | None = None,
        *,
        model: str = "mock-1",
        responder: Callable[[ProviderRequest], str] | None = None,
        latency_ms: int = 5,
    ) -> None:
        """Create a mock; without ``script`` and ``responder`` it runs in echo mode."""
        self.model = model
        self.script: list[ScriptItem] | None = list(script) if script is not None else None
        self.responder = responder or _echo
        self.requests: list[ProviderRequest] = []
        self.latency_ms = latency_ms

    def score(self, req: ProviderRequest) -> ProviderResponse:
        """Record ``req`` and return/raise the next scripted item."""
        self.requests.append(req)
        if self.script is None:
            item: ScriptItem = self.responder(req)
        elif not self.script:
            raise ProviderUnavailable("mock script exhausted")
        else:
            item = self.script.pop(0)
        if isinstance(item, BaseException):
            raise item
        if isinstance(item, ProviderResponse):
            return item
        return ProviderResponse(
            raw_text=item,
            provider=self.kind,
            model=self.model,
            stop_reason="end_turn",
            usage=TokenUsage(100, 50),
            latency_ms=self.latency_ms,
            request_id="req_mock",
        )
