""".NET family helpers (catalog 8.4): name corpora, member-ref matching, family rules."""

from __future__ import annotations

import re
from collections.abc import Iterable
from typing import Final

from malscope.core.parsed import DotnetModel

__all__ = ["FAMILY_RULES", "OBFUSCATOR_MARKERS", "member_key", "names_of", "suspicious_name"]

#: (obfuscator, marker substring) checked in TypeDef/TypeRef/CustomAttribute names.
OBFUSCATOR_MARKERS: Final = (
    ("ConfuserEx", "ConfusedByAttribute"),
    ("Dotfuscator", "DotfuscatorAttribute"),
    ("SmartAssembly", "SmartAssembly.Attributes.PoweredByAttribute"),
    ("Babel", "BabelAttribute"),
    ("Xenocode", "Xenocode"),
    ("Goliath", "ObfuscatedByGoliath"),
)
_EAZ: Final = re.compile(r"\A#=q")
_REACTOR_PID: Final = re.compile(r"<PrivateImplementationDetails>\{[0-9A-Fa-f-]{36}\}")

#: (family, required regexes - all must match somewhere in the corpus).
FAMILY_RULES: Final[tuple[tuple[str, tuple[re.Pattern[str], ...]], ...]] = tuple(
    (fam, tuple(re.compile(p) for p in pats))
    for fam, pats in (
        ("AsyncRAT", (r"\bAsyncRAT\b",)),
        ("AsyncRAT-like", (r"Client\.Connection\.ClientSocket", r"\bPastebin\b")),
        ("Quasar", (r"\bQuasar\.Client\b",)),
        ("Quasar (xClient)", (r"\bxClient\.Core\b",)),
        ("DcRat", (r"\bDcRat\b",)),
        ("XWorm", (r"\bXWorm\b",)),
        ("VenomRAT", (r"\bVenomRAT\b",)),
        ("RedLine", (r"\bScanningArgs\b", r"\bEntity\d{1,4}\b")),
        ("AgentTesla", (r"\bPW_\w{1,32}", r"\bSMTP_\w{1,32}")),
        ("AsyncRAT-config", (r"\bStub\.Settings\b", r"\bAes256\b", r"\bPor_ts\b")),
        ("AsyncRAT-config", (r"\bMasterKey\b", r"\bCertificate\b", r"\bServersignature\b")),
    )
)


def names_of(model: DotnetModel) -> list[str]:
    """TypeDef, MethodDef, TypeRef and custom-attribute names."""
    return [*model.type_defs, *model.method_defs, *model.type_refs, *model.custom_attributes]


def member_key(ref: str) -> str:
    """Normalise ``Ns.Type::Member`` / ``Ns.Type.Member`` to lower-case dotted form."""
    return ref.replace("::", ".").lower()


def suspicious_name(name: str) -> bool:
    """Non-printable, control/invisible or non-ASCII-letter heavy identifier."""
    if not name:
        return False
    if not name.isprintable():
        return True
    return any(
        0x200B <= ord(c) <= 0x200F or 0x202A <= ord(c) <= 0x202E or ord(c) > 0x2FF for c in name
    )


def any_name(names: Iterable[str], marker: str) -> str | None:
    """First name containing ``marker``."""
    return next((n for n in names if marker in n), None)


def eazfuscator(names: Iterable[str]) -> str | None:
    """First Eazfuscator ``#=q`` name."""
    return next((n for n in names if _EAZ.match(n)), None)


def reactor(names: Iterable[str]) -> str | None:
    """.NET Reactor ``<PrivateImplementationDetails>{GUID}`` marker."""
    return next((n for n in names if _REACTOR_PID.search(n)), None)
