"""Constants of the RTF family (catalog 8.8)."""

from __future__ import annotations

from typing import Final

REMOTE_PREFIXES: Final = ("http://", "https://", "\\\\", "file://")
URL_MONIKER: Final = "{79eac9e0-baf9-11ce-8c82-00aa004ba90b}"
FILE_MONIKER: Final = "{00000303-0000-0000-c000-000000000046}"
OLE2LINK_CLASSES: Final = frozenset({"ole2link"})
DEEP_GROUPS: Final = 100
HEX_NOISE: Final = 20
UNKNOWN_RATIO: Final = 0.30
MIN_INDICATORS: Final = 2
