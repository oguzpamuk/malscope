"""Small on-disk cache of threat-intelligence answers.

Repeated scans of the same sample must not burn the (often 4 requests per
minute) API quota. Entries are keyed by ``provider|kind|value`` and expire
after ``ttl_s``; errors are never cached. The file holds indicator values,
so it is written atomically with mode 0600 in a 0700 directory
(``$XDG_CACHE_HOME/malscope`` or ``~/.cache/malscope``). A damaged file is
ignored and replaced.
"""

from __future__ import annotations

import json
import os
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any, Final

from malscope.core.enums import IntelVerdict
from malscope.core.models import IntelResult
from malscope.reporting.writer import write_private_text

__all__ = ["IntelCache", "default_cache_path"]

_MAX_ENTRIES: Final = 5000
_MAX_FILE_BYTES: Final = 8 * 1024 * 1024
_FIELDS: Final = ("detections", "total", "label", "link", "note")


def default_cache_path() -> Path:
    """``$XDG_CACHE_HOME/malscope/intel-cache.json`` (default ``~/.cache``)."""
    base = os.environ.get("XDG_CACHE_HOME") or str(Path.home() / ".cache")
    return Path(base) / "malscope" / "intel-cache.json"


class IntelCache:
    """TTL cache; ``ttl_s <= 0`` disables it (nothing read or written)."""

    def __init__(
        self, path: Path | None, ttl_s: float, *, wall: Callable[[], float] = time.time
    ) -> None:
        self.path = path
        self.ttl_s = ttl_s
        self._wall = wall
        self._data: dict[str, dict[str, Any]] | None = None
        self._dirty = False

    @property
    def enabled(self) -> bool:
        """True when a path is set and the TTL is positive."""
        return self.path is not None and self.ttl_s > 0

    def _load(self) -> dict[str, dict[str, Any]]:
        if self._data is not None:
            return self._data
        self._data = {}
        if not self.enabled or self.path is None:
            return self._data
        try:
            if self.path.stat().st_size > _MAX_FILE_BYTES:
                return self._data
            doc = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return self._data
        if isinstance(doc, dict):
            self._data = {k: v for k, v in doc.items() if isinstance(v, dict)}
        return self._data

    @staticmethod
    def key(source: str, kind: str, value: str) -> str:
        """Cache key."""
        return f"{source}|{kind}|{value}"

    def get(self, source: str, kind: str, value: str) -> IntelResult | None:
        """A fresh cached result (``cached=True``) or ``None``."""
        if not self.enabled:
            return None
        entry = self._load().get(self.key(source, kind, value))
        if entry is None:
            return None
        ts = entry.get("t")
        if not isinstance(ts, (int, float)) or self._wall() - ts > self.ttl_s:
            return None
        try:
            verdict = IntelVerdict(str(entry.get("verdict")))
        except ValueError:
            return None
        if verdict in (IntelVerdict.ERROR, IntelVerdict.SKIPPED):
            return None
        extra = {f: entry.get(f) for f in _FIELDS}
        if not all(v is None or isinstance(v, (int, str)) for v in extra.values()):
            return None
        return IntelResult(source, verdict, cached=True, **extra)

    def put(self, kind: str, value: str, result: IntelResult) -> None:
        """Store a non-error result."""
        if not self.enabled or result.verdict in (IntelVerdict.ERROR, IntelVerdict.SKIPPED):
            return
        data = self._load()
        entry: dict[str, Any] = {"t": self._wall(), "verdict": result.verdict.value}
        entry.update({f: getattr(result, f) for f in _FIELDS})
        data[self.key(result.source, kind, value)] = entry
        self._dirty = True

    def save(self) -> None:
        """Write the cache (expired entries and the oldest beyond 5000 dropped)."""
        if not self.enabled or not self._dirty or self.path is None:
            return
        now = self._wall()
        live = {
            k: v
            for k, v in self._load().items()
            if isinstance(v.get("t"), (int, float)) and now - v["t"] <= self.ttl_s
        }
        if len(live) > _MAX_ENTRIES:
            keep = sorted(live.items(), key=lambda kv: kv[1]["t"])[-_MAX_ENTRIES:]
            live = dict(keep)
        try:
            write_private_text(self.path, json.dumps(live, ensure_ascii=True, sort_keys=True))
        except OSError:
            return
        self._dirty = False
