"""Optional dependency probing (ADR-10, NFR-17).

Only names from :data:`OPTIONAL_PACKAGES` can be probed; the probe uses
``importlib.util.find_spec`` which locates a top-level module without executing
it (SEC-31: no string coming from config or a sample is ever imported).
"""

from __future__ import annotations

import importlib.metadata
import importlib.util
from dataclasses import dataclass
from functools import cache
from typing import Final

__all__ = [
    "EXTRAS",
    "OPTIONAL_PACKAGES",
    "DependencyStatus",
    "dependency_report",
    "is_available",
    "version_of",
]


@dataclass(frozen=True, slots=True)
class _Pkg:
    module: str
    distribution: str


#: Logical package name (used in ``CheckSpec.requires``) -> import/distribution names.
OPTIONAL_PACKAGES: Final[dict[str, _Pkg]] = {
    "pefile": _Pkg("pefile", "pefile"),
    "olefile": _Pkg("olefile", "olefile"),
    "oletools": _Pkg("oletools", "oletools"),
    "dnfile": _Pkg("dnfile", "dnfile"),
    "LnkParse3": _Pkg("LnkParse3", "LnkParse3"),
    "yara-python": _Pkg("yara", "yara-python"),
    "anthropic": _Pkg("anthropic", "anthropic"),
    "defusedxml": _Pkg("defusedxml", "defusedxml"),
    "pyelftools": _Pkg("elftools", "pyelftools"),
    "pycdlib": _Pkg("pycdlib", "pycdlib"),
    "py7zr": _Pkg("py7zr", "py7zr"),
    "rarfile": _Pkg("rarfile", "rarfile"),
    "keyring": _Pkg("keyring", "keyring"),
}


#: ``pyproject.toml`` ``[project.optional-dependencies]`` (without ``full``/``dev``):
#: extra -> logical package names. ``malscope version`` lists only these (CR-10);
#: a unit test keeps the table equal to ``pyproject.toml``.
EXTRAS: Final[dict[str, tuple[str, ...]]] = {
    "pe": ("pefile",),
    "office": ("olefile", "oletools"),
    "dotnet": ("dnfile",),
    "lnk": ("LnkParse3",),
    "yara": ("yara-python",),
    "ai": ("anthropic",),
    "xml": ("defusedxml",),
    "keyring": ("keyring",),
}


@dataclass(frozen=True, slots=True)
class DependencyStatus:
    """Availability of one optional package (``malscope version`` output)."""

    name: str
    available: bool
    version: str | None


@cache
def is_available(name: str) -> bool:
    """Return True if the optional package ``name`` is importable.

    Raises:
        KeyError: If ``name`` is not a known optional package (catches typos
            in ``CheckSpec.requires`` at registration time).
    """
    pkg = OPTIONAL_PACKAGES[name]
    try:
        return importlib.util.find_spec(pkg.module) is not None
    except (ImportError, ValueError):
        return False


@cache
def version_of(name: str) -> str | None:
    """Return the installed distribution version of ``name`` or ``None``."""
    pkg = OPTIONAL_PACKAGES[name]
    try:
        return importlib.metadata.version(pkg.distribution)
    except importlib.metadata.PackageNotFoundError:
        return None


def dependency_report(*, declared_only: bool = False) -> tuple[DependencyStatus, ...]:
    """Return the status of every optional package, sorted by name.

    ``declared_only``: only packages installable through a ``pyproject.toml``
    extra (:data:`EXTRAS`); probe-only names such as ``py7zr`` are left out.
    """
    names = sorted(OPTIONAL_PACKAGES)
    if declared_only:
        declared = {p for pkgs in EXTRAS.values() for p in pkgs}
        names = [n for n in names if n in declared]
    return tuple(DependencyStatus(name, is_available(name), version_of(name)) for name in names)
