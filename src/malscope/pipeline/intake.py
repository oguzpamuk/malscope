"""Intake stage: target listing (orchestrator) and safe root opening (worker).

Orchestrator side (:func:`collect_targets`) only uses ``lstat``/``scandir``;
it never reads file content (I-1). Symlinks are skipped unless explicitly
allowed (FR-05); FIFOs, devices and sockets are always skipped and listed.

Worker side (:func:`open_root`, :func:`hash_path`) opens the root with
``O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC``, requires a regular file
(``fstat``), reads in bounded chunks and keeps at most ``max_root_size``
bytes in memory while hashing the whole file (FR-03 integrity check).
"""

from __future__ import annotations

import hashlib
import os
import stat
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Final

from malscope.core.context import ByteView
from malscope.core.errors import MalscopeError
from malscope.safety.limits import Budget, Limits
from malscope.safety.text import display_name, raw_name_b64

__all__ = [
    "IntakeResult",
    "RootData",
    "RootOpenError",
    "SkippedTarget",
    "Target",
    "collect_targets",
    "describe_target",
    "hash_path",
    "open_root",
]

_READ_CHUNK: Final = 1024 * 1024
_OPEN_FLAGS: Final = (
    os.O_RDONLY
    | getattr(os, "O_NOFOLLOW", 0)
    | getattr(os, "O_NONBLOCK", 0)
    | getattr(os, "O_CLOEXEC", 0)
)


class RootOpenError(MalscopeError):
    """The root sample cannot be opened as a regular file (exit 3)."""


@dataclass(frozen=True, slots=True)
class Target:
    """A file selected for scanning (no content read).

    Attributes:
        path: Filesystem path (from the user; never derived from a sample).
        name_display: Sanitised basename.
        name_raw_b64: Raw basename bytes, base64 (FR-04).
        size: ``lstat`` size.
        mtime_utc: ``lstat`` mtime as ISO-8601 UTC.
    """

    path: str
    name_display: str
    name_raw_b64: str
    size: int
    mtime_utc: str


@dataclass(frozen=True, slots=True)
class SkippedTarget:
    """A path that was not scanned and why (FR-05).

    Attributes:
        path_display: Sanitised path as given / found.
        reason: Short reason (``symlink``, ``fifo``, ``not found`` ...).
        explicit: True if the path was given on the command line (a skipped
            explicit target is a failed target, FR-43), False if it was found
            while walking a directory.
    """

    path_display: str
    reason: str
    explicit: bool = False


@dataclass(frozen=True, slots=True)
class IntakeResult:
    """Output of :func:`collect_targets` (sorted, deterministic)."""

    targets: tuple[Target, ...]
    skipped: tuple[SkippedTarget, ...]
    truncated: bool = False
    duplicates: tuple[SkippedTarget, ...] = ()


def _iso_utc(ts: float) -> str:
    return datetime.fromtimestamp(ts, UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


def describe_target(
    path: str, st: os.stat_result | None = None, *, open_path: str | None = None
) -> Target:
    """Build a :class:`Target` from ``lstat`` metadata only.

    ``open_path`` is the path the worker opens (the resolved target of a
    followed symlink, BUG-02); the display name always comes from ``path``.
    """
    info = st if st is not None else os.lstat(path)
    raw = os.fsencode(path)
    base = raw.rstrip(b"/").rsplit(b"/", 1)[-1] or raw
    return Target(
        path=open_path or path,
        name_display=display_name(base),
        name_raw_b64=raw_name_b64(base),
        size=info.st_size,
        mtime_utc=_iso_utc(info.st_mtime),
    )


def _special_reason(mode: int) -> str | None:
    if stat.S_ISFIFO(mode):
        return "fifo"
    if stat.S_ISCHR(mode) or stat.S_ISBLK(mode):
        return "device"
    if stat.S_ISSOCK(mode):
        return "socket"
    if not stat.S_ISREG(mode) and not stat.S_ISDIR(mode):
        return "special"
    return None


class _Collector:
    def __init__(self, max_files: int, follow_symlinks: bool) -> None:
        self.max_files = max_files
        self.follow = follow_symlinks
        self.targets: list[Target] = []
        self.skipped: list[SkippedTarget] = []
        self.duplicates: list[SkippedTarget] = []
        self.truncated = False
        self._seen_dirs: set[tuple[int, int]] = set()
        self._seen_files: set[tuple[int, int]] = set()

    def _skip(self, path: str, reason: str, *, explicit: bool = False) -> None:
        self.skipped.append(SkippedTarget(display_name(os.fsencode(path)), reason, explicit))

    def add_path(self, path: str) -> None:
        """Add one command-line path (file, directory or symlink)."""
        try:
            st = os.lstat(path)
        except FileNotFoundError:
            self._skip(path, "not found", explicit=True)
            return
        except OSError as exc:
            self._skip(path, f"unreadable: {exc.strerror}", explicit=True)
            return
        open_path: str | None = None
        if stat.S_ISLNK(st.st_mode):
            if not self.follow:
                self._skip(path, "symlink (use --follow-symlinks)", explicit=True)
                return
            try:
                st = Path(path).stat()
            except OSError:
                self._skip(path, "broken symlink", explicit=True)
                return
            open_path = os.path.realpath(path)
        if stat.S_ISDIR(st.st_mode):
            self._walk(open_path or path, st)
            return
        reason = _special_reason(st.st_mode)
        if reason is not None:
            self._skip(path, reason, explicit=True)
            return
        self._add_file(path, st, open_path)

    def _add_file(self, path: str, st: os.stat_result, open_path: str | None = None) -> None:
        key = (st.st_dev, st.st_ino)
        if key in self._seen_files:
            # Same file given twice / reached through another path (BUG-17).
            self.duplicates.append(
                SkippedTarget(display_name(os.fsencode(path)), "duplicate path (same file)")
            )
            return
        if len(self.targets) >= self.max_files:
            self.truncated = True
            return
        self._seen_files.add(key)
        self.targets.append(describe_target(path, st, open_path=open_path))

    def _walk(self, root: str, st: os.stat_result) -> None:
        stack = [(root, st)]
        while stack and not self.truncated:
            current, cur_st = stack.pop()
            key = (cur_st.st_dev, cur_st.st_ino)
            if key in self._seen_dirs:
                continue
            self._seen_dirs.add(key)
            try:
                with os.scandir(current) as it:
                    entries = sorted(it, key=lambda e: e.name)
            except OSError as exc:
                self._skip(current, f"unreadable directory: {exc.strerror}")
                continue
            subdirs: list[tuple[str, os.stat_result]] = []
            for entry in entries:
                self._visit_entry(entry, subdirs)
                if self._full():
                    break
            stack.extend(reversed(subdirs))

    def _full(self) -> bool:
        """``max_files`` reached (a method so type narrowing does not cache it)."""
        return self.truncated

    def _visit_entry(
        self, entry: os.DirEntry[str], subdirs: list[tuple[str, os.stat_result]]
    ) -> None:
        open_path: str | None = None
        try:
            if entry.is_symlink():
                if not self.follow:
                    self._skip(entry.path, "symlink")
                    return
                open_path = os.path.realpath(entry.path)
            st = entry.stat(follow_symlinks=self.follow)
        except OSError as exc:
            why = "broken symlink" if open_path is not None else f"unreadable: {exc.strerror}"
            self._skip(entry.path, why)
            return
        if stat.S_ISDIR(st.st_mode):
            subdirs.append((open_path or entry.path, st))
            return
        special = _special_reason(st.st_mode)
        if special is not None:
            self._skip(entry.path, special)
            return
        self._add_file(entry.path, st, open_path)


def collect_targets(
    paths: Iterable[str | os.PathLike[str]],
    *,
    max_files: int,
    follow_symlinks: bool = False,
) -> IntakeResult:
    """List regular files under ``paths`` (recursive, sorted, capped at ``max_files``).

    The same file reached twice (same path, hard link or followed symlink;
    compared by ``st_dev``/``st_ino``) is listed once; the repeats are
    returned in ``duplicates`` (BUG-17). Followed symlinks are opened through
    their resolved path (the worker uses ``O_NOFOLLOW``, BUG-02).
    """
    collector = _Collector(max_files, follow_symlinks)
    for path in paths:
        if collector.truncated:
            break
        collector.add_path(os.fspath(path))
    return IntakeResult(
        tuple(collector.targets),
        tuple(collector.skipped),
        collector.truncated,
        tuple(collector.duplicates),
    )


# --------------------------------------------------------------------------- #
# Worker side
# --------------------------------------------------------------------------- #


@dataclass(frozen=True, slots=True)
class RootData:
    """The root sample as seen by the worker.

    Attributes:
        view: First ``max_root_size`` bytes.
        size: Bytes kept in ``view``.
        truncated: True if the file is larger than ``max_root_size``.
        declared_size: Real file size when truncated.
        sha256_full: SHA256 of the whole file at open time (HELLO, FR-03).
    """

    view: ByteView
    size: int
    truncated: bool
    declared_size: int | None
    sha256_full: str


def _open_regular(path: str) -> int:
    try:
        fd = os.open(path, _OPEN_FLAGS)
    except OSError as exc:
        raise RootOpenError(f"cannot open target: {exc.strerror}") from exc
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise RootOpenError("target is not a regular file")
    except BaseException:
        os.close(fd)
        raise
    return fd


def open_root(path: str, limits: Limits, budget: Budget | None = None) -> RootData:
    """Read the root sample safely (bounded memory, full-file SHA256).

    Raises:
        RootOpenError: Not openable / not a regular file / symlink.
    """
    fd = _open_regular(path)
    digest = hashlib.sha256()
    kept = bytearray()
    total = 0
    try:
        while True:
            if budget is not None:
                budget.check()
            chunk = os.read(fd, _READ_CHUNK)
            if not chunk:
                break
            digest.update(chunk)
            room = limits.max_root_size - len(kept)
            if room > 0:
                kept += chunk[:room]
            total += len(chunk)
    except OSError as exc:
        raise RootOpenError(f"read error: {exc.strerror}") from exc
    finally:
        os.close(fd)
    truncated = total > len(kept)
    return RootData(
        view=ByteView(bytes(kept)),
        size=len(kept),
        truncated=truncated,
        declared_size=total if truncated else None,
        sha256_full=digest.hexdigest(),
    )


def hash_path(path: str) -> str | None:
    """Return the SHA256 of the whole file (end-of-analysis integrity check) or ``None``."""
    try:
        fd = _open_regular(path)
    except RootOpenError:
        return None
    digest = hashlib.sha256()
    try:
        while chunk := os.read(fd, _READ_CHUNK):
            digest.update(chunk)
    except OSError:
        return None
    finally:
        os.close(fd)
    return digest.hexdigest()
