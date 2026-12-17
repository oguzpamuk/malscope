"""Shared helpers for the WP-4 check families (OFF, RTF, PDF, LNK, SCR, ARC, HTM, WIN).

This module is private (leading underscore, skipped by check discovery) and
contains:

* Catalog-wide constants (catalog 8.0, common definitions): ``EXEC_EXT``,
  ``DOC_EXT``, ``LOLBINS`` and container type sets.
* Bounded, ReDoS-safe text scanning over parsed text models: every pattern is
  pre-compiled in a family ``_patterns.py`` module, the scanned text is
  truncated to :data:`MAX_SCAN_CHARS`, matches per pattern are capped and the
  budget is checked between patterns (SEC-16, catalog 6.4).
* Evidence builders that always record the pattern id, the offset/line and
  the matched value, so every finding explains *why* it fired.

Nothing here parses sample bytes: it only consumes parsed models (ADR-14).
"""

from __future__ import annotations

import base64
import binascii
import ipaddress
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Final, TypeVar

from malscope.core.check import CheckOutcome
from malscope.core.context import CheckContext
from malscope.core.enums import EvidenceForm, EvidenceKind, LocationKind, Severity
from malscope.core.errors import ModelUnavailable, SkipCheck
from malscope.core.filetypes import EXEC_TYPES, GROUPS, FileType
from malscope.core.modelkeys import SCRIPT, TEXT, ModelKey
from malscope.core.models import (
    MAX_EVIDENCE_ITEMS,
    ChildSummary,
    Evidence,
    FindingDraft,
    Location,
)

__all__ = [
    "ARCHIVE_EXT",
    "CONTAINER_TYPES",
    "DOC_EXT",
    "EXEC_EXT",
    "EXEC_TYPES",
    "LOLBINS",
    "MAX_SCAN_CHARS",
    "Match",
    "base_kind",
    "basename",
    "bounded",
    "child_types",
    "dedupe",
    "ext_of",
    "find_all",
    "first",
    "host_is_external",
    "is_exec_name",
    "is_lolbin_path",
    "line_number",
    "match_evidence",
    "require",
    "scan_script",
    "script_texts",
    "text_of",
    "unc_host",
]

T = TypeVar("T")

#: Regexes never see more than this many characters of one text (catalog 6.4: 32 MB
#: is the text view limit; checks scan the first 8 Mi characters, SEC-16).
MAX_SCAN_CHARS: Final = 8 * 1024 * 1024
#: At most this many matches per pattern are collected (evidence is capped at 20 anyway).
MAX_HITS_PER_PATTERN: Final = 32

#: Catalog 8.0 ``EXEC_EXT``.
EXEC_EXT: Final[frozenset[str]] = frozenset(
    [
        ".exe",
        ".dll",
        ".scr",
        ".pif",
        ".com",
        ".cpl",
        ".msi",
        ".msp",
        ".lnk",
        ".hta",
        ".js",
        ".jse",
        ".vbs",
        ".vbe",
        ".wsf",
        ".wsh",
        ".wsc",
        ".sct",
        ".ps1",
        ".psm1",
        ".bat",
        ".cmd",
        ".jar",
        ".reg",
        ".url",
        ".library-ms",
        ".searchconnector-ms",
        ".scf",
        ".msc",
        ".chm",
        ".iso",
        ".img",
        ".vhd",
        ".vhdx",
        ".one",
        ".xll",
        ".application",
        ".appref-ms",
        ".appx",
        ".msix",
        ".appinstaller",
        ".settingcontent-ms",
        ".inf",
        ".gadget",
    ]
)
#: Catalog 8.0 ``DOC_EXT``.
DOC_EXT: Final[frozenset[str]] = frozenset(
    [
        ".pdf",
        ".doc",
        ".docx",
        ".docm",
        ".xls",
        ".xlsx",
        ".xlsm",
        ".ppt",
        ".pptx",
        ".rtf",
        ".txt",
        ".jpg",
        ".jpeg",
        ".png",
        ".gif",
        ".csv",
        ".zip",
        ".rar",
        ".7z",
        ".html",
        ".htm",
    ]
)
#: Catalog 8.0 ``LOLBINS`` (program names without ``.exe``).
LOLBINS: Final[frozenset[str]] = frozenset(
    [
        "cmd",
        "powershell",
        "pwsh",
        "mshta",
        "rundll32",
        "regsvr32",
        "wscript",
        "cscript",
        "msiexec",
        "certutil",
        "bitsadmin",
        "conhost",
        "forfiles",
        "pcalua",
        "cmstp",
        "installutil",
        "msbuild",
        "odbcconf",
        "regasm",
        "regsvcs",
        "hh",
        "wmic",
        "schtasks",
        "curl",
        "msxsl",
        "ieexec",
        "mavinject",
        "finger",
        "explorer",
        "bash",
        "wsl",
        "scriptrunner",
        "syncappvpublishingserver",
    ]
)
#: Archive / disk image extensions (ARC-007, ARC-009).
ARCHIVE_EXT: Final[frozenset[str]] = frozenset(
    [
        ".zip",
        ".rar",
        ".7z",
        ".cab",
        ".tar",
        ".gz",
        ".tgz",
        ".iso",
        ".img",
        ".vhd",
        ".vhdx",
        ".xz",
        ".bz2",
    ]
)
#: Real types of containers (archive + disk image groups).
CONTAINER_TYPES: Final[frozenset[FileType]] = GROUPS["archive"] | GROUPS["diskimage"]


@dataclass(frozen=True, slots=True)
class Match:
    """One regex match.

    Attributes:
        pattern_id: Registry id of the matching pattern.
        value: Matched text (raw, untrusted).
        offset: Character offset in the scanned text (``None`` for normalized-only hits).
        normalized_only: True if the match exists only in the normalized text.
    """

    pattern_id: str
    value: str
    offset: int | None
    normalized_only: bool = False


#: Artifact types whose text is parsed source code (ANL-15, evidence ``static-code``).
CODE_TYPES: Final[frozenset[FileType]] = frozenset(
    (GROUPS["script_group"] - {FileType.CMDLINE}) | {FileType.VBA_SOURCE}
)


def require(ctx: CheckContext, key: ModelKey[T]) -> T:
    """Return a model; convert unavailability into ``SkipCheck`` (engine -> ``skipped``).

    Used by checks whose model depends on the real type (office: OLE or OOXML)
    and therefore cannot list it in ``CheckSpec.models``.
    """
    try:
        return ctx.model(key)
    except ModelUnavailable as exc:
        raise SkipCheck(exc.skip_reason, exc.model_name) from exc


def bounded(text: str) -> str:
    """Return ``text`` cut to :data:`MAX_SCAN_CHARS` characters."""
    return text if len(text) <= MAX_SCAN_CHARS else text[:MAX_SCAN_CHARS]


def find_all(
    ctx: CheckContext,
    patterns: Mapping[str, re.Pattern[str]],
    text: str,
    *,
    max_hits: int = MAX_HITS_PER_PATTERN,
) -> list[Match]:
    """Run every pattern over the bounded ``text``; return matches in pattern-id order."""
    scanned = bounded(text)
    out: list[Match] = []
    for pid in sorted(patterns):
        ctx.budget.check()
        for n, m in enumerate(patterns[pid].finditer(scanned)):
            if n >= max_hits:
                break
            out.append(Match(pid, m.group(0), m.start()))
    return out


def script_texts(ctx: CheckContext) -> tuple[str, str]:
    """Return ``(raw_text, normalized_text)`` of the SCRIPT model (declared in the spec)."""
    model = ctx.model(SCRIPT)
    return model.raw_text, model.normalized_text


def text_of(ctx: CheckContext) -> str:
    """Return the TEXT view text (declared in the spec or converted to ``SkipCheck``)."""
    return require(ctx, TEXT).text


def scan_script(
    ctx: CheckContext, patterns: Mapping[str, re.Pattern[str]]
) -> tuple[list[Match], str]:
    """Scan raw and normalized script text; normalized-only hits are flagged.

    Returns:
        ``(matches, raw_text)``; raw text is returned for line-number lookup.
    """
    raw, norm = script_texts(ctx)
    raw_hits = find_all(ctx, patterns, raw)
    seen = {(m.pattern_id, _norm(m.value)) for m in raw_hits}
    extra: list[Match] = []
    if norm and norm != raw:
        for m in find_all(ctx, patterns, norm):
            key = (m.pattern_id, _norm(m.value))
            if key not in seen:
                seen.add(key)
                extra.append(Match(m.pattern_id, m.value, None, normalized_only=True))
    return raw_hits + extra, raw


def _norm(value: str) -> str:
    return " ".join(value.split()).casefold()


def dedupe(matches: Iterable[Match]) -> list[Match]:
    """Keep the first match per ``(pattern_id, normalized value)``."""
    seen: set[tuple[str, str]] = set()
    out: list[Match] = []
    for m in matches:
        key = (m.pattern_id, _norm(m.value))
        if key not in seen:
            seen.add(key)
            out.append(m)
    return out


def base_kind(ctx: CheckContext) -> EvidenceKind:
    """Evidence kind of a match in this artifact's raw text (catalog 3.2, 6.3, 9.4).

    * artifact produced by a decode step -> ``decoded-string``;
    * ``cmdline`` built from a structural field (LNK arguments) -> ``static-structure``;
    * parsed code (script types, ``html_script``, ``pdf_js``, ``vba_source``) ->
      ``static-code`` (ANL-15: a match in code is not a random binary string);
    * otherwise ``static-string``.
    """
    extraction = ctx.artifact.extraction
    if extraction is not None and extraction.is_decoded:
        return EvidenceKind.DECODED_STRING
    if ctx.real_type is FileType.CMDLINE:
        return EvidenceKind.STATIC_STRUCTURE
    if ctx.real_type in CODE_TYPES:
        return EvidenceKind.STATIC_CODE
    return EvidenceKind.STATIC_STRING


def line_number(text: str, offset: int) -> int:
    """Return the 1-based line of ``offset`` in ``text``."""
    return text.count("\n", 0, max(0, offset)) + 1


def match_evidence(
    ctx: CheckContext,
    match: Match,
    text: str,
    *,
    raises: bool = False,
    location_kind: LocationKind = LocationKind.TEXT_LINE,
    path: str | None = None,
    prefix: str = "",
) -> Evidence:
    """Build a ``pattern`` evidence item with pattern id, offset and line."""
    kind = EvidenceKind.DECODED_STRING if match.normalized_only else base_kind(ctx)
    location = None
    if match.offset is not None:
        location = Location(
            kind=location_kind,
            offset=match.offset,
            line=line_number(text, match.offset),
            path=path,
        )
    elif path is not None:
        location = Location(kind=location_kind, path=path)
    return Evidence(
        form=EvidenceForm.PATTERN,
        value=prefix + match.value,
        kind=kind,
        location=location,
        pattern_id=match.pattern_id,
        offsets=() if match.offset is None else (match.offset,),
        raises_severity=raises,
    )


def first(items: Iterable[T], limit: int = MAX_EVIDENCE_ITEMS) -> tuple[T, ...]:
    """Return at most ``limit`` items as a tuple."""
    out: list[T] = []
    for item in items:
        if len(out) >= limit:
            break
        out.append(item)
    return tuple(out)


# --------------------------------------------------------------------------- #
# Names, paths and hosts
# --------------------------------------------------------------------------- #

_SEP_RE: Final = re.compile(r"[\\/]")


def basename(path: str) -> str:
    """Return the last component of a Windows or POSIX path."""
    return _SEP_RE.split(path.rstrip("\\/"))[-1] if path else ""


def ext_of(name: str) -> str | None:
    """Return the lower-cased last extension of ``name`` (with dot) or ``None``."""
    base = basename(name).rstrip(" .")
    if "." not in base:
        return None
    ext = "." + base.rsplit(".", 1)[-1].lower()
    return ext if 1 < len(ext) <= 20 else None


def is_exec_name(name: str) -> bool:
    """Return True if the last extension of ``name`` is in ``EXEC_EXT``."""
    ext = ext_of(name)
    return ext is not None and ext in EXEC_EXT


def is_lolbin_path(path: str | None) -> str | None:
    """Return the LOLBin program name if ``path`` names one (with or without ``.exe``)."""
    if not path:
        return None
    name = basename(path.strip().strip('"')).lower()
    if name.endswith(".exe"):
        name = name[:-4]
    return name if name in LOLBINS else None


_UNC_RE: Final = re.compile(
    r"^\\\\(?P<host>[A-Za-z0-9._-]{1,253})(?:@SSL)?(?:@\d{1,5})?(?:\\|$)", re.IGNORECASE
)
_FILE_URL_RE: Final = re.compile(
    r"^file:/{2,4}(?P<host>[A-Za-z0-9._-]{1,253})(?:@SSL)?(?:@\d{1,5})?/", re.I
)


def unc_host(path: str | None) -> str | None:
    r"""Return the host of a UNC path (``\\host[@SSL][@port]\...``) or host-ful ``file://`` URL."""
    if not path:
        return None
    value = path.strip().strip('"')
    m = _UNC_RE.match(value) or _FILE_URL_RE.match(value)
    return m.group("host") if m else None


def host_is_external(host: str, allowlist: Iterable[str] = ()) -> bool:
    """STR-010 host rule: FQDN or IP is external; a bare NetBIOS name is internal.

    Hosts equal to, or ending with ``.<entry>`` of, an allowlisted domain are internal.
    """
    h = host.lower().rstrip(".")
    for entry in allowlist:
        e = entry.lower().lstrip(".")
        if e and (h == e or h.endswith("." + e)):
            return False
    try:
        ipaddress.ip_address(h)
    except ValueError:
        return "." in h
    return True


def child_types(ctx: CheckContext) -> frozenset[FileType]:
    """Real types of direct children."""
    return frozenset(c.real_type for c in ctx.children)


# --------------------------------------------------------------------------- #
# Outcome, context windows and pure data decoding
# --------------------------------------------------------------------------- #


def outcome(
    evidence: Iterable[Evidence],
    *,
    default: Severity,
    severity: Severity | None = None,
    reason: str | None = None,
    detail: str | None = None,
    **metrics: int,
) -> CheckOutcome:
    """Return ``hit`` with one draft (ADR-02) or ``passed`` if ``evidence`` is empty.

    ``severity`` equal to ``default`` is normalised to ``None``; a differing
    severity always carries ``reason`` (FR-27).
    """
    items = first(evidence)
    if not items:
        return CheckOutcome.passed(**metrics)
    effective = None if severity is None or severity is default else severity
    if effective is not None and not reason:
        raise ValueError("severity change requires a reason")
    return CheckOutcome.hit(
        FindingDraft(
            evidence=items,
            severity=effective,
            severity_reason=reason if effective is not None else None,
            detail=detail,
        ),
        **metrics,
    )


def window(text: str, offset: int | None, radius: int = 400) -> str:
    """Return the line around ``offset``, at most ``radius`` chars per side (same expression)."""
    if offset is None:
        return ""
    start = max(text.rfind("\n", max(0, offset - radius), offset) + 1, offset - radius, 0)
    end_nl = text.find("\n", offset, offset + radius)
    end = end_nl if end_nl >= 0 else min(len(text), offset + radius)
    return text[start:end]


def match_window(text: str, match: Match, radius: int = 400) -> str:
    """Window of a match; normalized-only matches use the matched value itself."""
    return match.value if match.offset is None else window(text, match.offset, radius)


_MAX_DECODE_CHARS: Final = 1 << 20


def try_b64(value: str) -> bytes | None:
    """Strictly base64-decode at most 1 Mi chars of ``value``; ``None`` on failure."""
    s = "".join(value[:_MAX_DECODE_CHARS].split())
    s = s[: len(s) - len(s) % 4] if not s.endswith("=") else s
    if len(s) < 4:
        return None
    try:
        return base64.b64decode(s, validate=True)
    except (binascii.Error, ValueError):
        return None


def try_hex(value: str) -> bytes | None:
    """Decode at most 1 Mi hex chars of ``value``; ``None`` on failure."""
    s = "".join(value[:_MAX_DECODE_CHARS].split())
    s = s[: len(s) - len(s) % 2]
    try:
        return bytes.fromhex(s) if s else None
    except ValueError:
        return None


def b64_utf16(value: str) -> str | None:
    """Decode a PowerShell ``-EncodedCommand`` argument (base64 of UTF-16LE)."""
    raw = try_b64(value)
    if raw is None or len(raw) < 2:
        return None
    try:
        text = raw[: len(raw) - len(raw) % 2].decode("utf-16-le")
    except UnicodeDecodeError:
        return None
    printable = sum(ch.isprintable() or ch in "\r\n\t" for ch in text)
    return text if text and printable / len(text) >= 0.9 else None


#: Magic -> coarse class used for severity decisions on decoded data.
_MAGICS: Final[tuple[tuple[bytes, str], ...]] = (
    (b"MZ", "pe"),
    (b"\x7fELF", "elf"),
    (b"PK\x03\x04", "zip"),
    (b"Rar!", "rar"),
    (b"7z\xbc\xaf\x27\x1c", "7z"),
    (b"MSCF", "cab"),
    (b"\x1f\x8b", "gzip"),
    (b"%PDF", "pdf"),
    (b"\xd0\xcf\x11\xe0", "ole"),
    (b"L\x00\x00\x00\x01\x14\x02\x00", "lnk"),
)
EXEC_MAGIC_CLASSES: Final = frozenset({"pe", "elf", "lnk"})
ARCHIVE_MAGIC_CLASSES: Final = frozenset({"zip", "rar", "7z", "cab", "gzip"})


def magic_class(data: bytes) -> str:
    """Return a coarse content class of decoded bytes (``pe``, ``zip``, ``text``, ``binary``)."""
    for magic, name in _MAGICS:
        if data.startswith(magic):
            return name
    sample = data[:4096]
    if sample and sum(32 <= b < 127 or b in (9, 10, 13) for b in sample) / len(sample) > 0.95:
        return "text"
    return "binary"


def decoded_children(ctx: CheckContext) -> tuple[ChildSummary, ...]:
    """Direct children produced by a decode step (base64/hex/xor ...)."""
    return tuple(c for c in ctx.children if c.extraction.is_decoded)


def child_evidence(child: ChildSummary, *, raises: bool = False) -> Evidence:
    """Evidence describing a child artifact (real type, size, SHA256, decode chain)."""
    chain = ",".join(child.extraction.decode_chain)
    return Evidence(
        form=EvidenceForm.CHILD,
        value=(
            f"child {child.artifact_id} type={child.real_type.value} size={child.size} "
            f"sha256={child.sha256}" + (f" decode={chain}" if chain else "")
        ),
        kind=EvidenceKind.DECODED_STRING if chain else EvidenceKind.STATIC_STRUCTURE,
        location=child.extraction.location,
        raises_severity=raises,
    )


def field_evidence(
    name: str,
    value: str,
    *,
    location: Location | None = None,
    raises: bool = False,
    kind: EvidenceKind = EvidenceKind.STATIC_STRUCTURE,
) -> Evidence:
    """Evidence for a structural field ``NAME=value`` (catalog 5.2 ``field``)."""
    return Evidence(
        form=EvidenceForm.FIELD,
        value=f"{name}={value}",
        kind=kind,
        location=location,
        raises_severity=raises,
    )


def metric_evidence(value: str, *, raises: bool = False) -> Evidence:
    """Evidence for a computed metric (counts, ratios)."""
    return Evidence(
        form=EvidenceForm.METRIC,
        value=value,
        kind=EvidenceKind.STATIC_STRUCTURE,
        raises_severity=raises,
    )


def url_host_allowed(url: str, allowlist: Iterable[str]) -> bool:
    """True if ``url`` matches an ``installer_allowlist`` entry (host or host/path prefix)."""
    m = _URL_HOST_RE.match(url.strip())
    if not m:
        return False
    host = m.group("host").lower()
    rest = (host + m.group("path")).lower()
    for entry in allowlist:
        e = entry.lower().strip().rstrip("/")
        if not e:
            continue
        if "/" in e:
            if rest.startswith(e):
                return True
        elif host == e or host.endswith("." + e):
            return True
    return False


_URL_HOST_RE: Final = re.compile(
    r"^[a-z][a-z0-9+.-]{0,15}://(?:[^@/\s]{0,256}@)?(?P<host>[^/:?#\s]{1,253})(?::\d{1,5})?"
    r"(?P<path>[^\s]{0,2048})",
    re.IGNORECASE,
)
