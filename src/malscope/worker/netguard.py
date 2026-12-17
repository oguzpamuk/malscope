"""In-process network guard for the worker (SEC-05, I-3, ST-50).

:func:`install` replaces socket creation and name resolution in both the
``socket`` and ``_socket`` modules with functions that raise
:class:`NetworkForbidden`. It is defence in depth only: C extensions that call
the OS directly are not stopped (the deployment profile, SEC-06, handles that).

This is the only module outside ``scoring/providers`` allowed to import
``socket`` (05_ARCHITECTURE 19.2).
"""

from __future__ import annotations

import _socket
import socket  # noqa: TID251  # SEC-ALLOW: SEC-05 network guard needs the module to patch it
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any, Final, NoReturn

from malscope.core.errors import MalscopeError

__all__ = ["GUARDED_NAMES", "NetworkForbidden", "guarded", "install", "is_installed", "uninstall"]

#: Patched attributes (present in ``socket`` and/or ``_socket``).
GUARDED_NAMES: Final = (
    "socket",
    "create_connection",
    "create_server",
    "socketpair",
    "fromfd",
    "getaddrinfo",
    "getnameinfo",
    "gethostbyname",
    "gethostbyname_ex",
    "gethostbyaddr",
)

_ORIGINALS: dict[tuple[str, str], Any] = {}


class NetworkForbidden(MalscopeError, PermissionError):
    """Raised by every guarded socket function inside the worker (SEC-05)."""


def _deny(*_args: Any, **_kwargs: Any) -> NoReturn:
    raise NetworkForbidden("network access is forbidden in the analysis worker (SEC-05)")


class _GuardedSocket(socket.socket):
    """Socket class whose constructor always raises."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        del args, kwargs
        _deny()


def is_installed() -> bool:
    """Return True if the guard is active in this process."""
    return bool(_ORIGINALS)


def install() -> None:
    """Activate the guard (idempotent)."""
    if _ORIGINALS:
        return
    for module in (socket, _socket):
        for name in GUARDED_NAMES:
            if hasattr(module, name):
                _ORIGINALS[(module.__name__, name)] = getattr(module, name)
                setattr(module, name, _GuardedSocket if name == "socket" else _deny)


def uninstall() -> None:
    """Restore the original functions (tests only; the worker never uninstalls)."""
    modules = {"socket": socket, "_socket": _socket}
    for (mod_name, name), original in _ORIGINALS.items():
        setattr(modules[mod_name], name, original)
    _ORIGINALS.clear()


@contextmanager
def guarded() -> Iterator[None]:
    """Context manager installing the guard for a block (tests)."""
    was_installed = is_installed()
    install()
    try:
        yield
    finally:
        if not was_installed:
            uninstall()
