"""``malscope version``: tool, catalog, Python and optional dependency status."""

from __future__ import annotations

import platform

from malscope import CATALOG_VERSION, __version__
from malscope.core.deps import EXTRAS, dependency_report
from malscope.core.enums import ExitCode

__all__ = ["run_version"]


def run_version() -> int:
    """Print version information and return 0."""
    print(f"malscope {__version__}")
    print(f"catalog  {CATALOG_VERSION}")
    print(f"python   {platform.python_version()}")
    print("optional dependencies (pip install 'malscope[EXTRA]'):")
    extra_of = {pkg: extra for extra, pkgs in EXTRAS.items() for pkg in pkgs}
    for dep in dependency_report(declared_only=True):
        state = (dep.version or "installed") if dep.available else "missing"
        print(f"  {dep.name:<12} {state:<12} [{extra_of[dep.name]}]")
    return int(ExitCode.OK)
