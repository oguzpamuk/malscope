"""Pre-compiled, bounded patterns and constants of the ARC family (catalog 8.13)."""

from __future__ import annotations

import re
from typing import Final

_I: Final = re.IGNORECASE

#: ARC-001: traversal into the Startup folder.
STARTUP_PATH: Final = re.compile(
    r"\\(?:AppData\\Roaming\\)?Microsoft\\Windows\\Start Menu\\Programs\\Startup\\", _I
)
#: ARC-001 critical escalation extensions.
TRAVERSAL_EXEC_EXT: Final = frozenset({".exe", ".lnk", ".bat", ".vbs", ".hta"})
DRIVE_LETTER: Final = re.compile(r"^[A-Za-z]:")

#: ARC-008 / GEN-002: document extension followed by another extension.
DOUBLE_EXT: Final = re.compile(
    r"\.(?P<doc>pdf|docx?|xlsx?|pptx?|rtf|txt|jpe?g|png|gif|csv|zip|rar|html?)"
    r"[\s._-]{0,64}\.(?P<ext>\w{2,5})$",
    _I,
)
DOUBLE_EXT_ALLOW: Final = frozenset({("tar", "gz")})
#: ARC-008 / GEN-004: whitespace padding before the extension.
#: The run is only tried at its first character (lookbehind) so a long run costs
#: O(n), not O(n x 1024) (BUG-06 class); names are capped at 4096 bytes.
PADDING: Final = re.compile(
    "(?<![\\s\\u2000-\\u200A\\u3000_.])[\\s\\u2000-\\u200A\\u3000_.]{5,4096}\\.(?P<ext>\\w{2,5})$"
)
#: ARC-008 / GEN-003: bidi controls and invisible characters.
BIDI: Final = frozenset(
    [*range(0x202A, 0x202F), *range(0x2066, 0x206A), *range(0x200B, 0x2010), 0xFEFF, 0x00AD]
)
RLM: Final = 0x200F

#: ARC-006: visible launcher extensions.
LAUNCHER_EXT: Final = frozenset({".lnk", ".exe", ".bat", ".js", ".vbs", ".cmd"})
LOADER_EXT: Final = frozenset(
    {".dll", ".exe", ".js", ".vbs", ".ps1", ".bat", ".cmd", ".hta", ".wsf"}
)

#: ARC-005 anomaly tag for overlapping entries (Fifield-type bomb).
OVERLAP_TAG: Final = "overlapping_entries"
#: ARC-009 anomaly tags produced by the archive analyzer.
ZIP_ANOMALY_TAGS: Final = frozenset(
    {"concatenated_zip", "multiple_eocd", "lfh_cd_mismatch", "lfh_only_entries", "prepended_data"}
)
#: ARC-011: known image builders (application/system id substrings).
IMAGE_BUILDERS: Final = ("IMGBURN", "MKISOFS", "OSCDIMG", "POWERISO", "PYCDLIB", "GENISOIMAGE")
FS_VIEW_MISMATCH_TAG: Final = "fs_view_mismatch"
