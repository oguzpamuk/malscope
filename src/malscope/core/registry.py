"""Registries for checks, analyzers, extractors, reporters and scoring providers.

All plugin kinds use the same pattern (NFR-11): a typed registry plus explicit
discovery. Discovery imports only (a) sub-modules of malscope's own plugin
packages and (b) entry points whose distribution is allow-listed in config
(SEC-31, SEC-81). No module name ever comes from a sample or free config text.
"""

from __future__ import annotations

import importlib
import importlib.metadata
import pkgutil
from collections.abc import Callable, Iterable, Iterator
from fnmatch import fnmatchcase
from typing import Generic, TypeVar

from malscope.core.check import RegisteredCheck
from malscope.core.enums import CheckScope, Priority
from malscope.core.errors import RegistryError
from malscope.core.filetypes import FileType

__all__ = [
    "CHECK_PACKAGES",
    "CORRELATION_PACKAGES",
    "DEFAULT_REGISTRY",
    "CheckRegistry",
    "NamedRegistry",
    "discover_checks",
    "discover_modules",
    "load_attribute",
]

T = TypeVar("T")

#: Built-in artifact-check packages, imported only inside the worker (SEC-31/81).
CHECK_PACKAGES: tuple[str, ...] = ("malscope.checks",)
#: Built-in correlation (CMB) packages, imported by the orchestrator; they only
#: depend on ``malscope.core`` and never see sample bytes.
CORRELATION_PACKAGES: tuple[str, ...] = ("malscope.correlation",)
ENTRY_POINT_GROUP = "malscope.checks"


class CheckRegistry:
    """In-memory registry of checks keyed by id.

    Iteration order is always sorted by check id (FR-21 determinism).
    """

    def __init__(self) -> None:
        self._checks: dict[str, RegisteredCheck] = {}
        self._slugs: dict[str, str] = {}

    def register(self, item: RegisteredCheck) -> None:
        """Add a check.

        Raises:
            RegistryError: On duplicate id or slug.
        """
        spec = item.spec
        if spec.id in self._checks:
            raise RegistryError(f"duplicate check id {spec.id} ({item.module})")
        if spec.slug is not None:
            if spec.slug in self._slugs:
                raise RegistryError(f"duplicate slug {spec.slug}")
            self._slugs[spec.slug] = spec.id
        self._checks[spec.id] = item

    def get(self, id_or_slug: str) -> RegisteredCheck:
        """Return a check by id or slug."""
        key = self._slugs.get(id_or_slug, id_or_slug)
        try:
            return self._checks[key]
        except KeyError as exc:
            raise RegistryError(f"unknown check {id_or_slug!r}") from exc

    def __contains__(self, id_or_slug: object) -> bool:
        return (
            isinstance(id_or_slug, str) and self._slugs.get(id_or_slug, id_or_slug) in self._checks
        )

    def __len__(self) -> int:
        return len(self._checks)

    def __iter__(self) -> Iterator[RegisteredCheck]:
        return iter(self.all())

    def all(
        self,
        *,
        scope: CheckScope | None = None,
        include_next: bool = False,
    ) -> tuple[RegisteredCheck, ...]:
        """Return registered checks sorted by id, optionally filtered."""
        return tuple(
            c
            for _, c in sorted(self._checks.items())
            if (scope is None or c.spec.scope is scope)
            and (include_next or c.spec.priority is Priority.MVP)
        )

    def for_type(self, real_type: FileType, *, is_root: bool) -> tuple[RegisteredCheck, ...]:
        """Return checks statically applicable to ``real_type``."""
        return tuple(c for c in self.all() if c.spec.applies(real_type, is_root=is_root))

    def match(self, pattern: str) -> tuple[RegisteredCheck, ...]:
        """Return checks whose id or slug matches the glob (``--enable/--disable``)."""
        return tuple(
            c
            for c in self.all(include_next=True)
            if fnmatchcase(c.spec.id, pattern)
            or (c.spec.slug and fnmatchcase(c.spec.slug, pattern))
        )

    def families_with_type_pack(self) -> frozenset[str]:
        """Families that have at least one MVP type-specific (non ``*``) check (GEN-021)."""
        return frozenset(c.spec.family for c in self.all() if "*" not in c.spec.applies_to)

    def validate_suppressions(self, extra_ids: Iterable[str] = ()) -> None:
        """Ensure every ``suppresses`` target exists in this registry or ``extra_ids``."""
        known = set(self._checks) | set(extra_ids)
        for c in self.all(include_next=True):
            missing = [s for s in c.spec.suppresses if s not in known]
            if missing:
                raise RegistryError(f"{c.spec.id} suppresses unknown checks {missing}")


class NamedRegistry(Generic[T]):
    """Simple name -> plugin registry used for analyzers, extractors, reporters, providers."""

    def __init__(self, kind: str) -> None:
        self.kind = kind
        self._items: dict[str, T] = {}

    def register(self, name: str) -> Callable[[T], T]:
        """Decorator registering ``obj`` under ``name``."""

        def deco(obj: T) -> T:
            if name in self._items:
                raise RegistryError(f"duplicate {self.kind} {name!r}")
            self._items[name] = obj
            return obj

        return deco

    def add(self, name: str, obj: T) -> None:
        """Imperative registration."""
        self.register(name)(obj)

    def get(self, name: str) -> T:
        """Return the plugin registered as ``name``."""
        try:
            return self._items[name]
        except KeyError as exc:
            raise RegistryError(f"unknown {self.kind} {name!r}") from exc

    def names(self) -> tuple[str, ...]:
        """Sorted registered names."""
        return tuple(sorted(self._items))

    def items(self) -> tuple[tuple[str, T], ...]:
        """Sorted ``(name, plugin)`` pairs."""
        return tuple(sorted(self._items.items()))


DEFAULT_REGISTRY = CheckRegistry()


def _iter_submodules(package: str) -> Iterable[str]:
    pkg = importlib.import_module(package)
    paths = getattr(pkg, "__path__", None)
    if paths is None:
        return ()
    return sorted(m.name for m in pkgutil.walk_packages(paths, prefix=f"{package}.") if not m.ispkg)


def discover_checks(
    *,
    allowed_plugins: Iterable[str] = (),
    packages: Iterable[str] = CHECK_PACKAGES,
    registry: CheckRegistry | None = None,
) -> CheckRegistry:
    """Import built-in check modules and allow-listed third-party entry points.

    Must run inside the worker for artifact checks (SEC-81); the orchestrator
    may call it to list metadata. Idempotent per process.

    Args:
        allowed_plugins: Distribution names from ``plugins.allow`` config.
        packages: Built-in packages to scan (fixed; tests may override).
        registry: Target registry (default: ``DEFAULT_REGISTRY``).
    """
    target = registry if registry is not None else DEFAULT_REGISTRY
    for package in packages:
        for module in _iter_submodules(package):
            if module.rsplit(".", 1)[-1].startswith("_"):
                continue
            importlib.import_module(module)
    allowed = set(allowed_plugins)
    if allowed:
        for ep in sorted(
            importlib.metadata.entry_points(group=ENTRY_POINT_GROUP), key=lambda e: e.name
        ):
            dist = ep.dist.name if ep.dist is not None else ""
            if dist in allowed:
                ep.load()
    # Suppression targets may be registered in the other process (worker vs
    # orchestrator); the pipeline validates them against the merged catalog.
    return target


def discover_modules(
    packages: Iterable[str],
    *,
    optional: bool = False,
    on_error: Callable[[str, Exception], None] | None = None,
) -> tuple[str, ...]:
    """Import every non-private sub-module of fixed, built-in plugin packages.

    Used for analyzer/extractor packages (worker) and similar registries whose
    modules self-register at import time. Package names always come from code
    constants, never from a sample or free config text (SEC-31).

    Args:
        packages: Package names to walk (sorted, deterministic import order).
        optional: Skip a package that is not installed instead of raising.
        on_error: Called with ``(module, exc)`` when a sub-module fails to
            import; the walk continues. ``None`` re-raises.

    Returns:
        Sorted names of the modules imported successfully.
    """
    imported: list[str] = []
    for package in packages:
        try:
            modules = _iter_submodules(package)
        except ModuleNotFoundError as exc:
            if optional and exc.name is not None and package.startswith(exc.name):
                continue
            raise
        for module in modules:
            if module.rsplit(".", 1)[-1].startswith("_"):
                continue
            try:
                importlib.import_module(module)
            except Exception as exc:
                if on_error is None:
                    raise
                on_error(module, exc)
                continue
            imported.append(module)
    return tuple(sorted(imported))


def load_attribute(module: str, attr: str, *, optional: bool = False) -> object | None:
    """Import a fixed, built-in ``module`` and return its attribute ``attr``.

    The only sanctioned way (besides discovery) to resolve a ``module:attr``
    reference such as the type detector or the worker entry point (SEC-31).

    Args:
        module: Dotted module name (a code constant).
        attr: Attribute name.
        optional: Return ``None`` instead of raising when the module or the
            attribute does not exist.

    Raises:
        RegistryError: If not found and ``optional`` is False.
    """
    try:
        mod = importlib.import_module(module)
    except ModuleNotFoundError as exc:
        if optional and exc.name is not None and module.startswith(exc.name):
            return None
        raise RegistryError(f"module {module!r} not found") from exc
    value = getattr(mod, attr, None)
    if value is None and not optional:
        raise RegistryError(f"{module}:{attr} not found")
    return value
