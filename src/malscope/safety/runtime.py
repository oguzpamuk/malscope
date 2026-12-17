"""Run-time hygiene for the orchestrator (SECBUG-15; SEC-06/22/26/42).

* :func:`python_runtime_warning` - interpreter older than the security
  baseline for the stdlib parsers malscope relies on (tarfile, zipfile ...);
* :func:`root_warning` - running as root (SEC-06, RV-57);
* :func:`safe_temp_root` / :class:`TempDirs` - ``temp_root`` ownership and
  mode check, stale-directory sweep and exit-time cleanup.
"""

from __future__ import annotations

import atexit
import os
import stat
import sys
import tempfile
import threading
import time
from collections.abc import Callable
from typing import Final

from malscope.safety.fs import create_temp_dir, remove_tree

__all__ = [
    "PYTHON_SECURITY_BASELINE",
    "TempDirs",
    "python_runtime_warning",
    "root_warning",
    "safe_temp_root",
]

#: Lowest patch release per minor version with the tarfile/zipfile fixes malscope
#: depends on (CVE-2025-8194 tarfile negative offsets, CVE-2025-4517/4330
#: tarfile filters, CVE-2024-12718). Older patch releases still run: their
#: parsers are inside the sandboxed worker, but the report carries a warning.
PYTHON_SECURITY_BASELINE: Final[dict[tuple[int, int], int]] = {
    (3, 11): 14,
    (3, 12): 12,
    (3, 13): 6,
}
_TEMP_PREFIX: Final = "malscope-"
_STALE_AFTER_S: Final = 24 * 3600


def python_runtime_warning(version: tuple[int, int, int] | None = None) -> str | None:
    """Return a warning code if the interpreter is below the security baseline."""
    major, minor, micro = version or sys.version_info[:3]
    need = PYTHON_SECURITY_BASELINE.get((major, minor))
    if need is not None and micro < need:
        current, baseline = f"{major}.{minor}.{micro}", f"{major}.{minor}.{need}"
        return f"python_runtime_below_security_baseline:{current}<{baseline}"
    return None


def root_warning(euid: int | None = None) -> str | None:
    """Return a warning code when running as root (SEC-06: use an unprivileged user)."""
    if euid is None:
        geteuid = getattr(os, "geteuid", None)
        if geteuid is None:  # pragma: no cover - Windows
            return None
        euid = int(geteuid())
    return "running_as_root" if euid == 0 else None


def safe_temp_root(path: str | None) -> tuple[str | None, str | None]:
    """Validate a configured ``temp_root`` (SEC-22).

    Returns ``(path_to_use, warning)``: an existing directory owned by the
    current user and not group/world-writable is used as is; anything else
    falls back to the system temp directory with a warning code.
    """
    if not path:
        return None, None
    try:
        st = os.lstat(path)
    except OSError:
        return None, "temp_root_unusable:missing"
    if not stat.S_ISDIR(st.st_mode):
        return None, "temp_root_unusable:not_a_directory"
    getuid = getattr(os, "getuid", None)
    if getuid is not None and st.st_uid != getuid():
        return None, "temp_root_unusable:foreign_owner"
    if st.st_mode & 0o022:
        return None, "temp_root_unusable:group_or_world_writable"
    return path, None


class TempDirs:
    """Per-root temp directories: created 0700, removed on exit, stale ones swept (SEC-26)."""

    def __init__(self, clock: Callable[[], float] = time.time) -> None:
        self._live: set[str] = set()
        self._lock = threading.Lock()
        self._clock = clock
        self._registered = False

    def create(self, root: str | None) -> str:
        """Create a ``malscope-*`` directory and remember it until :meth:`remove`."""
        path = create_temp_dir(root, _TEMP_PREFIX)
        with self._lock:
            self._live.add(path)
            if not self._registered:
                atexit.register(self.remove_all)
                self._registered = True
        return path

    def remove(self, path: str) -> None:
        """Remove one directory (symlink-attack safe ``rmtree``)."""
        try:
            remove_tree(path)
        finally:
            with self._lock:
                self._live.discard(path)

    def remove_all(self) -> None:
        """Remove every directory still alive (``atexit``)."""
        with self._lock:
            live = list(self._live)
        for path in live:
            self.remove(path)

    def sweep(self, root: str | None, max_age_s: float = _STALE_AFTER_S) -> tuple[str, ...]:
        """Remove ``malscope-*`` directories of this user older than ``max_age_s``."""
        base = root or tempfile.gettempdir()
        removed: list[str] = []
        getuid = getattr(os, "getuid", None)
        try:
            entries = list(os.scandir(base))
        except OSError:
            return ()
        now = self._clock()
        for entry in entries:
            if not entry.name.startswith(_TEMP_PREFIX):
                continue
            try:
                st = entry.stat(follow_symlinks=False)
            except OSError:
                continue
            if not stat.S_ISDIR(st.st_mode) or (getuid is not None and st.st_uid != getuid()):
                continue
            with self._lock:
                if entry.path in self._live:
                    continue
            if now - st.st_mtime > max_age_s:
                remove_tree(entry.path)
                removed.append(entry.path)
        return tuple(removed)


#: Process-wide registry used by the orchestrator.
TEMP_DIRS: Final = TempDirs()
