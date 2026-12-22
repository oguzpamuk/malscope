r"""API key storage for the AI and threat-intelligence providers.

Adapted from intel2sigma's ``credentials.py``. Lookup order per provider:

1. Its environment variable (CI and containers; wins when set).
2. The operating system's credential store through the optional ``keyring``
   package (``pip install 'malscope[keyring]'``): macOS Keychain, Windows
   Credential Manager, Secret Service / KWallet on Linux.
3. A private fallback file for machines without a credential store
   (``$XDG_CONFIG_HOME/malscope/credentials.json``, Windows
   ``%APPDATA%\\malscope\\credentials.json``): written atomically with mode
   0600 in a 0700 directory.

Keys are entered only through ``malscope auth login`` (hidden prompt): never
as a command-line argument, never in a config file (config load error),
never printed (``mask`` shows the last four characters at most), never
logged. The CLI reads them before the environment scrub, wraps them in a
:class:`~malscope.safety.secrets.SecretValue` and no worker process ever
sees them (SEC-70/72).
"""

from __future__ import annotations

import contextlib
import json
import os
import stat
import sys
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

__all__ = [
    "PROVIDERS",
    "SERVICE",
    "Provider",
    "credentials_file",
    "delete",
    "looks_like_key",
    "lookup",
    "mask",
    "store",
    "store_backend",
]

#: Service name in the OS credential store.
SERVICE: Final = "malscope"
_MAX_FILE_BYTES: Final = 64 * 1024


@dataclass(frozen=True, slots=True)
class Provider:
    """A provider that needs an API key."""

    name: str
    title: str
    env: str


#: Providers in display order (``--provider`` values).
PROVIDERS: Final[dict[str, Provider]] = {
    p.name: p
    for p in (
        Provider("ai", "Anthropic (AI score)", "MALSCOPE_AI_API_KEY"),
        Provider("virustotal", "VirusTotal", "MALSCOPE_VT_API_KEY"),
        Provider(
            "abusech", "abuse.ch (MalwareBazaar, URLhaus, ThreatFox)", "MALSCOPE_ABUSECH_API_KEY"
        ),
        Provider("abuseipdb", "AbuseIPDB", "MALSCOPE_ABUSEIPDB_API_KEY"),
    )
}


def credentials_file() -> Path:
    """Path of the fallback file (no credential store available)."""
    if sys.platform == "win32":
        base = Path(os.environ.get("APPDATA") or Path.home() / "AppData" / "Roaming")
    else:
        base = Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config")
    return base / "malscope" / "credentials.json"


def _keyring() -> Any:
    """The ``keyring`` module when a usable backend exists, else ``None``."""
    try:
        import keyring
        from keyring.backends import fail
    except ImportError:
        return None
    try:
        if isinstance(keyring.get_keyring(), fail.Keyring):
            return None  # installed, but no credential store on this machine
    except Exception:
        return None
    return keyring


def store_backend() -> str:
    """``keychain`` when the OS credential store is usable, else ``file``."""
    return "keychain" if _keyring() is not None else "file"


def _read_file() -> dict[str, str]:
    path = credentials_file()
    try:
        if path.stat().st_size > _MAX_FILE_BYTES:
            return {}
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    if not isinstance(data, dict):
        return {}
    return {str(k): str(v) for k, v in data.items() if isinstance(v, str)}


def _write_file(data: dict[str, str]) -> Path:
    from malscope.reporting.writer import write_private_text

    path = credentials_file()
    if sys.platform != "win32" and path.parent.is_dir():
        mode = stat.S_IMODE(path.parent.stat().st_mode)
        if mode & 0o077:  # tighten an existing directory: owner bits only
            os.chmod(path.parent, mode & 0o700)  # noqa: PTH101 - seclint SL015 audits os.chmod
    return write_private_text(path, json.dumps(data, sort_keys=True))


def lookup(name: str, environ: Mapping[str, str] | None = None) -> tuple[str | None, str]:
    """Return ``(key, source)``; source is ``env``, ``keychain``, ``file`` or ``none``."""
    prov = PROVIDERS[name]
    env = os.environ if environ is None else environ
    value = (env.get(prov.env) or "").strip()
    if value:
        return value, "env"
    kr = _keyring()
    if kr is not None:
        try:
            value = (kr.get_password(SERVICE, name) or "").strip()
        except Exception:
            value = ""
        if value:
            return value, "keychain"
    value = _read_file().get(name, "").strip()
    if value:
        return value, "file"
    return None, "none"


def store(name: str, key: str) -> str:
    """Save a key; returns ``keychain`` or the path of the fallback file."""
    PROVIDERS[name]
    kr = _keyring()
    if kr is not None:
        try:
            kr.set_password(SERVICE, name, key)
        except Exception:  # noqa: S110 - fall back to the private file
            pass
        else:
            _drop_from_file(name)  # do not leave an older copy on disk
            return "keychain"
    data = _read_file()
    data[name] = key
    return str(_write_file(data))


def delete(name: str) -> list[str]:
    """Remove a stored key everywhere; returns where it was removed from."""
    PROVIDERS[name]
    removed: list[str] = []
    kr = _keyring()
    if kr is not None:
        try:
            if kr.get_password(SERVICE, name):
                kr.delete_password(SERVICE, name)
                removed.append("keychain")
        except Exception:  # noqa: S110
            pass
    if _drop_from_file(name):
        removed.append(str(credentials_file()))
    return removed


def _drop_from_file(name: str) -> bool:
    data = _read_file()
    if data.pop(name, None) is None:
        return False
    if data:
        _write_file(data)
    else:
        _unlink(credentials_file())
    return True


def _unlink(path: Path) -> None:
    with contextlib.suppress(FileNotFoundError):
        path.unlink()


def looks_like_key(key: str) -> bool:
    """Plausibility check before saving (catches pasted commands or empty input)."""
    return 16 <= len(key) <= 512 and key.isprintable() and not any(c.isspace() for c in key)


def mask(key: str) -> str:
    """A form of the key that is safe to display."""
    return f"…{key[-4:]}" if len(key) >= 12 else "…"
