"""Start-up ``sys.path`` hardening (SEC-32, ST-53, SECBUG-05).

Imported first by :mod:`malscope` (package ``__init__``), so it runs before any
other module is imported. Uses only ``os``/``sys`` (already loaded by the
interpreter): importing anything else here could itself load a planted module
from the working directory.
"""

from __future__ import annotations

import os
import sys

__all__ = ["harden_sys_path"]


def harden_sys_path() -> tuple[str, ...]:
    """Remove ``''``, ``.`` and the current directory from ``sys.path``.

    ``python -m`` puts the working directory first on ``sys.path``; when that is
    a sample directory, ``json.py``/``hashlib.py``/``zipfile.py`` placed there
    would run inside the orchestrator that holds the API key. ``python -I``/
    ``-P`` (``sys.flags.safe_path``) never adds it.

    Returns:
        The removed entries.
    """
    try:
        cwd: str | None = os.path.realpath(os.getcwd())  # noqa: PTH109 - no pathlib import here
    except OSError:
        cwd = None
    removed = []
    for entry in list(sys.path):
        if entry in ("", ".") or (cwd is not None and os.path.realpath(entry) == cwd):
            sys.path.remove(entry)
            removed.append(entry)
    return tuple(removed)
