"""HTTPS transport for passive threat-intelligence lookups (``malscope.intel``).

Network access stays inside ``scoring/providers`` (SEC-65): ``malscope.intel``
builds requests and parses answers but never imports a network module; it
calls :func:`https_request` through an injectable transport.

Same guarantees as the AI transport (:mod:`.anthropic`): https only, default
TLS verification, no redirects (a 3xx is returned as an error response), the
proxy settings captured before the environment scrub, a bounded response
size, and API-key headers marked *unredirected* and never logged.
"""

from __future__ import annotations

import urllib.error
import urllib.request  # noqa: TID251 - SEC-65: network allowed only in scoring/providers
from collections.abc import Callable, Mapping
from typing import Final

from malscope.scoring.providers.anthropic import HttpResponse, _opener

__all__ = ["MAX_RESPONSE_BYTES", "IntelTransport", "https_request"]

#: Larger answers are cut (the parser then reports an error, nothing is trusted).
MAX_RESPONSE_BYTES: Final = 2 * 1024 * 1024
#: Header names that carry API keys (lower case).
_SECRET_HEADERS: Final = frozenset({"x-apikey", "auth-key", "key", "authorization"})

#: ``(method, url, headers, body, timeout_s) -> HttpResponse``; raises
#: ``TimeoutError`` or ``ConnectionError``.
IntelTransport = Callable[[str, str, Mapping[str, str], bytes | None, float], HttpResponse]


def https_request(
    method: str, url: str, headers: Mapping[str, str], body: bytes | None, timeout_s: float
) -> HttpResponse:
    """Send one GET/POST request; TLS is always verified and redirects are refused."""
    if method not in ("GET", "POST"):
        raise ValueError("unsupported method")
    if not url.startswith("https://"):
        raise ConnectionError("only https:// endpoints are allowed")
    plain = {k: v for k, v in headers.items() if k.lower() not in _SECRET_HEADERS}
    request = urllib.request.Request(  # noqa: S310, TID251 - https only (checked above)
        url, data=body, headers=plain, method=method
    )
    for name, value in headers.items():
        if name.lower() in _SECRET_HEADERS:
            request.add_unredirected_header(name, value)
    try:
        with _opener().open(request, timeout=timeout_s) as resp:
            data = resp.read(MAX_RESPONSE_BYTES + 1)
            return HttpResponse(resp.status, {k.lower(): v for k, v in resp.headers.items()}, data)
    except urllib.error.HTTPError as exc:
        data = exc.read(MAX_RESPONSE_BYTES + 1) if exc.fp is not None else b""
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
