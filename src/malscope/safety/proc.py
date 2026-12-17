"""Process-level secret hygiene for the orchestrator and the worker (SEC-72/73, SECBUG-04).

``os.environ.pop`` only edits the libc environment array. The environment
block the kernel exposes as ``/proc/<pid>/environ`` is the *initial* block on
the process stack, so a compromised worker (same uid) could read the API key
from its parent, and proxy/AWS credentials from its own block. This module:

* removes secret variables from ``os.environ`` (after the proxy settings have
  been captured for the AI transport) - :func:`scrub_orchestrator_env`;
* overwrites the values of secret variables in the initial environment block
  in place (Linux) - :func:`wipe_initial_environ`;
* makes the orchestrator non-dumpable (``prctl(PR_SET_DUMPABLE, 0)``: its
  ``/proc/<pid>/environ``/``mem`` become root-owned) and disables core dumps
  (``RLIMIT_CORE=0``) - :func:`harden_orchestrator`;
* spawns workers with an allowlisted environment - :func:`worker_environment`
  and :func:`restricted_environ`.

Every step is best effort and silent when unsupported (non-Linux, no libc
symbol, unusual memory layout): it never breaks a scan.
"""

from __future__ import annotations

import contextlib
import os
import re
import sys
import threading
from collections.abc import Iterator, Mapping, MutableMapping
from pathlib import Path
from typing import Final

__all__ = [
    "SECRET_ENV_PREFIXES",
    "WORKER_ENV_ALLOWLIST",
    "harden_orchestrator",
    "is_secret_env",
    "proxy_settings",
    "restricted_environ",
    "scrub_orchestrator_env",
    "wipe_initial_environ",
    "worker_environment",
]

#: Variables that hold or route secrets (SEC-72, 04_SECURITY SEC-03 skeleton).
SECRET_ENV_PREFIXES: Final = (
    "ANTHROPIC_",
    "MALSCOPE_AI_",
    "MALSCOPE_LLM_",
    "MALSCOPE_REDACTION_",
    "OPENAI_",
    "AWS_",
    "AZURE_",
    "GOOGLE_APPLICATION_CREDENTIALS",
    "GITHUB_TOKEN",
    "GH_TOKEN",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "FTP_PROXY",
    "SOCKS_PROXY",
)
#: Name fragments that mark a variable as secret wherever they appear.
_SECRET_NAME_RE: Final = re.compile(
    r"(?:API_?KEY|ACCESS_?KEY|SECRET|TOKEN|PASSW(?:OR)?D|_PWD$|^PWD_|CREDENTIAL|PRIVATE_?KEY"
    r"|SESSION|COOKIE|AUTH)",
    re.IGNORECASE,
)
#: The only variables a worker needs (SECBUG-04: allowlist, not blocklist).
WORKER_ENV_ALLOWLIST: Final = frozenset(
    {
        "PATH",
        "LANG",
        "LANGUAGE",
        "TZ",
        "TMPDIR",
        "TEMP",
        "TMP",
        "PYTHONPATH",
        "PYTHONHASHSEED",
        "PYTHONIOENCODING",
        "PYTHONUTF8",
        "PYTHONSAFEPATH",
        "PYTHONDONTWRITEBYTECODE",
        "SYSTEMROOT",
        "WINDIR",
        "COMSPEC",
        "PATHEXT",
    }
)
_WORKER_ENV_PREFIXES: Final = ("LC_",)
_PROXY_KEYS: Final = ("http", "https", "all", "ftp", "no")
_PR_SET_DUMPABLE: Final = 4

_spawn_lock = threading.Lock()
_proxies: dict[str, str] | None = None


def is_secret_env(name: str) -> bool:
    """True for variables that hold credentials or route traffic through credentials."""
    upper = name.upper()
    if upper == "PWD":  # the shell's working directory, not a password
        return False
    return upper.startswith(SECRET_ENV_PREFIXES) or bool(_SECRET_NAME_RE.search(upper))


def worker_environment(environ: Mapping[str, str]) -> dict[str, str]:
    """The allowlisted subset of ``environ`` handed to a worker."""
    return {
        k: v
        for k, v in environ.items()
        if (k.upper() in WORKER_ENV_ALLOWLIST or k.upper().startswith(_WORKER_ENV_PREFIXES))
        and not is_secret_env(k)
    }


def _snapshot_proxies(environ: Mapping[str, str]) -> dict[str, str]:
    out: dict[str, str] = {}
    lowered = {k.lower(): v for k, v in environ.items()}
    for scheme in _PROXY_KEYS:
        value = lowered.get(f"{scheme}_proxy")
        if value:
            out[scheme] = value
    return out


def proxy_settings() -> dict[str, str] | None:
    """Proxy settings captured before the scrub (``None`` if never scrubbed).

    The AI transport (``scoring/providers``) uses these instead of reading the
    environment, so the orchestrator can drop credential-bearing proxy
    variables without breaking corporate proxies.
    """
    return dict(_proxies) if _proxies is not None else None


def scrub_orchestrator_env(environ: MutableMapping[str, str] | None = None) -> tuple[str, ...]:
    """Capture proxy settings, then delete secret variables; returns removed names."""
    global _proxies
    env = os.environ if environ is None else environ
    if _proxies is None:
        _proxies = _snapshot_proxies(env)
    removed = sorted(k for k in list(env) if is_secret_env(k))
    for key in removed:
        env.pop(key, None)
    return tuple(removed)


def _env_block() -> tuple[int, bytes] | None:
    """``(address, content)`` of this process's initial environment block (Linux)."""
    try:
        content = Path("/proc/self/environ").read_bytes()
        stat = Path("/proc/self/stat").read_text("ascii", "replace")
    except OSError:
        return None
    fields = stat[stat.rindex(")") + 2 :].split()
    # proc(5): field 50 is env_start, 51 env_end; ``fields[0]`` is field 3.
    try:
        start, end = int(fields[47]), int(fields[48])
    except (IndexError, ValueError):
        return None
    if end - start != len(content) or start <= 0:
        return None
    return start, content


def wipe_initial_environ() -> tuple[str, ...]:
    """Overwrite secret values in the initial environment block (``/proc/self/environ``).

    Linux only; the block is verified byte-for-byte through ``ctypes`` before
    anything is written, so an unexpected layout is skipped, never corrupted.
    Returns the names whose values were wiped.
    """
    if not sys.platform.startswith("linux"):
        return ()
    found = _env_block()
    if found is None:
        return ()
    start, content = found
    import ctypes  # noqa: TID251  # SEC-ALLOW: SEC-73 (in-place wipe of the env block)

    try:
        if ctypes.string_at(start, len(content)) != content:
            return ()
    except (OSError, ValueError):  # pragma: no cover - unreadable address
        return ()
    wiped: list[str] = []
    offset = 0
    for entry in content.split(b"\x00"):
        name, sep, value = entry.partition(b"=")
        text = name.decode("latin-1")
        if sep and value and is_secret_env(text):
            ctypes.memset(start + offset + len(name) + 1, 0, len(value))
            wiped.append(text)
        offset += len(entry) + 1
    return tuple(wiped)


def _set_not_dumpable() -> bool:
    if not sys.platform.startswith("linux"):
        return False
    import ctypes  # noqa: TID251  # SEC-ALLOW: SEC-73 prctl(PR_SET_DUMPABLE, 0)

    try:
        libc = ctypes.CDLL(None, use_errno=True)  # SEC-ALLOW: SEC-73 (libc)
        prctl = libc.prctl
    except (OSError, AttributeError):
        return False
    return int(prctl(_PR_SET_DUMPABLE, 0, 0, 0, 0)) == 0


def _no_core_dumps() -> bool:
    try:
        import resource
    except ImportError:  # pragma: no cover - non-POSIX
        return False
    try:
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    except (ValueError, OSError):
        return False
    return True


def harden_orchestrator() -> tuple[str, ...]:
    """SEC-73 for the orchestrator: no core dumps, not dumpable, secrets wiped.

    Returns the steps that were applied (``core0``, ``nodump``, ``wiped:<n>``).
    """
    steps: list[str] = []
    if _no_core_dumps():
        steps.append("core0")
    if _set_not_dumpable():
        steps.append("nodump")
    wiped = wipe_initial_environ()
    if wiped:
        steps.append(f"wiped:{len(wiped)}")
    return tuple(steps)


@contextlib.contextmanager
def restricted_environ() -> Iterator[None]:
    """Temporarily reduce ``os.environ`` to :func:`worker_environment` (spawn only).

    ``multiprocessing`` ``spawn`` execs the child with the parent's current
    environment; holding a process-wide lock, the environment is swapped for
    the allowlist while the child is started and restored afterwards. Secrets
    were already removed by :func:`scrub_orchestrator_env`, so other threads
    can at most miss a non-secret variable during the swap.
    """
    with _spawn_lock:
        saved = dict(os.environ)
        allowed = worker_environment(saved)
        # Spawned interpreters (worker, multiprocessing resource tracker) start
        # with ``-c`` and would put the CWD - possibly a sample directory - first
        # on ``sys.path`` (SEC-32, SECBUG-05).
        allowed["PYTHONSAFEPATH"] = "1"
        try:
            for key in list(os.environ):
                if key not in allowed:
                    del os.environ[key]
            os.environ.update(allowed)
            yield
        finally:
            for key in list(os.environ):
                if key not in saved:
                    del os.environ[key]
            for key, value in saved.items():
                if os.environ.get(key) != value:
                    os.environ[key] = value
