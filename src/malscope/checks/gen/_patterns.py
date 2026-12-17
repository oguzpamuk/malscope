"""GEN family patterns (catalog 8.1). Registered in :mod:`malscope.checks.gen._regex`."""

from __future__ import annotations

import re
from typing import Final

from malscope.checks.gen._regex import Pat, register

__all__ = [
    "B64_RUN",
    "DATA_URI_PREFIX",
    "DEC_RUN",
    "DOUBLE_EXT",
    "ENCODED_PE",
    "NAME_PADDING",
    "encoded_pe_value",
]

#: GEN-002 (applied to a bounded file name).
DOUBLE_EXT: Final = register(
    "GEN_DOUBLE_EXT_01",
    r"\.(pdf|docx?|xlsx?|pptx?|rtf|txt|jpe?g|png|gif|csv|zip|rar|html?)[\s._-]{0,64}\.(\w{2,5})$",
    max_len=96,
)
#: GEN-004: five or more padding characters right before the extension.
NAME_PADDING: Final = register(
    "GEN_NAME_PADDING_01",
    r"(?<![\s\u2000-\u200A\u3000_.])[\s\u2000-\u200A\u3000_.]{5,512}\.\w{2,5}$",
    max_len=528,
)


def _hex_sig(hex_bytes: str) -> str:
    sep = r"(?:[\s,]{0,3}(?:0x|\\x)?)"
    pairs = [hex_bytes[i : i + 2] for i in range(0, len(hex_bytes), 2)]
    return r"(?:0x|\\x)?" + sep.join(pairs)


#: GEN-016 encoded PE header variants: (label, pattern).
ENCODED_PE: Final[tuple[tuple[str, Pat], ...]] = (
    (
        "base64 PE header",
        register(
            "GEN_B64_PE_01",
            r"TVqQAAMAAAAEAAAA|TVpQAAIAAAAEAA8A|TVoAAAAAAAAAAAAA",
            flags=0,
            max_len=16,
        ),
    ),
    ("base64 PE header", register("GEN_B64_PE_02", r"TVq[A-Za-z0-9+/]{10}", flags=0, max_len=13)),
    (
        "reversed base64 PE header",
        register("GEN_RB64_PE_01", r"AAAAEAAAAMAAQqVT", flags=0, max_len=16),
    ),
    ("hex PE header", register("GEN_HEX_PE_01", _hex_sig("4D5A90000300000004000000"), max_len=96)),
    (
        "decimal PE header",
        register(
            "GEN_DEC_PE_01",
            r"\b77\s{0,3},\s{0,3}90\s{0,3},\s{0,3}144\s{0,3},\s{0,3}0\s{0,3},\s{0,3}3\s{0,3},\s{0,3}0\b",
            max_len=64,
        ),
    ),
)

#: GEN-017: maximal runs of base64 alphabet (incl. line breaks); length filtered in code.
B64_RUN: Final = register(
    "GEN_B64_BLOB_01",
    r"(?<![A-Za-z0-9+/=\r\n])[A-Za-z0-9+/=\r\n]{256,4194304}",
    flags=0,
    max_len=4_194_304,
)
#: GEN-017: decimal byte arrays ``77, 90, 144, ...``; comma count filtered in code.
DEC_RUN: Final = register(
    "GEN_DEC_BLOB_01",
    r"(?<![\d,])\d{1,3}(?:[ \t]{0,4},[ \t\r\n]{0,4}\d{1,3}){64,1048576}\b",
    flags=0,
    max_len=8_388_608,
)
#: GEN-017 FP guard: blobs preceded by a data-URI image prefix are ignored.
DATA_URI_PREFIX: Final = re.compile(r"data:image/[a-z0-9.+-]{1,32};base64,\s{0,8}$", re.IGNORECASE)


def encoded_pe_value(label: str, matched: str) -> str:
    """Canonical GEN-016 evidence value (GEN-017 reuses it so suppression matches)."""
    return f"{label}: {matched[:64]}"
