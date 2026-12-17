"""Safe temporary directories and child files (SEC-22, SEC-23, owner WP-2).

Child files are always named ``<sha256>.bin``, created with
``O_EXCL | O_NOFOLLOW`` and mode ``0600``; sample-derived names never reach
the filesystem (SEC-21).
"""

from __future__ import annotations

import hashlib
import os
import re
import secrets
import shutil
import tempfile
from collections.abc import Iterable
from pathlib import Path

__all__ = [
    "create_temp_dir",
    "is_within",
    "open_dir",
    "remove_tree",
    "write_child",
    "write_child_stream",
]

_SHA256 = re.compile(r"[0-9a-f]{64}")
_WFLAGS = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC


def create_temp_dir(root: str | None = None, prefix: str = "malscope-") -> str:
    """Create a ``0700`` temp dir via ``mkdtemp`` (never ``mktemp``)."""
    path = tempfile.mkdtemp(prefix=prefix, dir=root)
    Path(path).chmod(0o700)
    return path


def open_dir(path: str) -> int:
    """Open a directory fd without following a final symlink."""
    return os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)


def write_child(tmpdir_fd: int, sha256_hex: str, chunks: Iterable[bytes]) -> str:
    """Write ``chunks`` to ``<sha256>.bin`` (0600) inside ``tmpdir_fd``; return the name.

    Raises:
        ValueError: If ``sha256_hex`` is not 64 lower-case hex characters.
        FileExistsError: If the file already exists (never overwritten).
    """
    if not _SHA256.fullmatch(sha256_hex):
        raise ValueError("invalid sha256")
    name = f"{sha256_hex}.bin"
    fd = os.open(name, _WFLAGS, 0o600, dir_fd=tmpdir_fd)
    with os.fdopen(fd, "wb") as fh:
        for chunk in chunks:
            fh.write(chunk)
    return name


def write_child_stream(tmpdir_fd: int, chunks: Iterable[bytes]) -> tuple[str, str]:
    """Write chunks of unknown hash to a ``.part`` file, then rename to ``<sha256>.bin``.

    Returns:
        ``(file_name, sha256_hex)``. If the target already exists the part file
        is removed and the existing name is returned (same content).
    """
    part = secrets.token_hex(16) + ".part"
    digest = hashlib.sha256()
    fd = os.open(part, _WFLAGS, 0o600, dir_fd=tmpdir_fd)
    with os.fdopen(fd, "wb") as fh:
        for chunk in chunks:
            digest.update(chunk)
            fh.write(chunk)
    sha = digest.hexdigest()
    name = f"{sha}.bin"
    try:
        os.stat(name, dir_fd=tmpdir_fd, follow_symlinks=False)
    except FileNotFoundError:
        os.rename(part, name, src_dir_fd=tmpdir_fd, dst_dir_fd=tmpdir_fd)
    else:
        os.unlink(part, dir_fd=tmpdir_fd)
    return name, sha


def is_within(child: str, parent: str) -> bool:
    """True if ``realpath(child)`` is ``realpath(parent)`` or below it (SEC-22/24)."""
    c = Path(os.path.realpath(child))
    p = Path(os.path.realpath(parent))
    return c == p or p in c.parents


def remove_tree(path: str) -> None:
    """Remove a temp tree with the symlink-attack resistant ``rmtree`` (SEC-22).

    Raises:
        RuntimeError: If the platform's ``rmtree`` is not symlink-attack safe.
    """
    if not shutil.rmtree.avoids_symlink_attacks:
        raise RuntimeError("rmtree is not symlink-attack safe on this platform")
    shutil.rmtree(path, ignore_errors=True)
