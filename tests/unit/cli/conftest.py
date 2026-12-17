"""Make the shared ``factories`` helper (tests/unit/scoring) importable."""

from __future__ import annotations

import sys
from pathlib import Path

_SCORING = str(Path(__file__).resolve().parents[1] / "scoring")
if _SCORING not in sys.path:
    sys.path.insert(0, _SCORING)
