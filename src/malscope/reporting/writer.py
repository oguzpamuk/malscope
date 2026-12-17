"""Atomic, private report writing (SEC-25): temp file + ``os.replace``, files 0600, new dirs 0700.

Output paths come from the user (CLI), never from the sample. In a directory
scan the file name is ``<sha256>.<ext>`` (05_ARCHITECTURE C-16).
"""

from __future__ import annotations

import contextlib
import os
import secrets
from pathlib import Path

__all__ = ["report_path", "write_private_text"]


def report_path(out_dir: Path, sha256: str, extension: str) -> Path:
    """Return ``out_dir/<sha256>.<extension>`` (sha256 is pipeline-computed hex)."""
    if not sha256 or any(c not in "0123456789abcdef" for c in sha256):
        raise ValueError("sha256 must be lowercase hex")
    return out_dir / f"{sha256}.{extension.lstrip('.')}"


def write_private_text(path: Path, text: str) -> Path:
    """Write ``text`` atomically with mode 0600; parents are created with mode 0700.

    The final path is never followed if it is a symlink (it is replaced).
    """
    path = Path(path)
    parent = path.parent if str(path.parent) else Path()
    parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    tmp = parent / f".{path.name}.{secrets.token_hex(6)}.tmp"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(tmp, flags, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        tmp.replace(path)
    except BaseException:
        with contextlib.suppress(FileNotFoundError):
            tmp.unlink()
        raise
    return path
