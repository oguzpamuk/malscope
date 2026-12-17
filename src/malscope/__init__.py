"""malscope - static malware analysis pipeline (never executes samples)."""

from __future__ import annotations

import sys as _sys

from malscope._bootstrap import harden_sys_path as _harden_sys_path

if _sys.argv[:1] == ["-m"] and not _sys.flags.safe_path:
    # ``python -m malscope`` from a sample directory: drop the CWD before any
    # other import can resolve against it (SEC-32, SECBUG-05).
    _harden_sys_path()

__all__ = ["CATALOG_VERSION", "__version__"]

__version__ = "0.1.0"
#: Bumped whenever a check is added/removed or its logic changes.
CATALOG_VERSION = "2026.10"
