"""``python -I -m malscope`` entry point (prefer the ``malscope`` console script, SEC-32).

The package ``__init__`` already removed the working directory from
``sys.path``; it is removed again here (``runpy`` may have re-added it) before
the CLI is imported (SECBUG-05).
"""

from __future__ import annotations

import sys

from malscope._bootstrap import harden_sys_path

harden_sys_path()

from malscope.cli import main  # noqa: E402 - must follow the sys.path hardening

if __name__ == "__main__":
    sys.exit(main())
