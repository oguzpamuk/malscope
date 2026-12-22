"""``malscope auth``: store, show or remove API keys (adapted from intel2sigma).

* ``auth login [--provider P]`` - asks for the key with hidden input (nothing
  echoed, nothing in shell history) and stores it in the OS credential store,
  or in a private 0600 file when there is none.
* ``auth status`` - where each provider's key comes from, masked.
* ``auth logout [--provider P]`` - deletes the stored key everywhere.

A key is never accepted as a command-line argument or printed.
"""

from __future__ import annotations

import argparse
import getpass
import importlib.util
import sys

from malscope import credentials
from malscope.core.enums import ExitCode

__all__ = ["run_auth"]

_SOURCE_TEXT = {
    "env": "environment variable {env}",
    "keychain": "operating system credential store",
    "file": "private file {file}",
}


def _err(msg: str) -> None:
    print(f"malscope: {msg}", file=sys.stderr)


def _login(name: str) -> int:
    prov = credentials.PROVIDERS[name]
    if not sys.stdin.isatty():
        _err(
            "`auth login` needs an interactive terminal so the key can be typed without being "
            f"shown. In CI, set {prov.env} from your secret store instead."
        )
        return int(ExitCode.USAGE)
    print(f"Paste your {prov.title} API key and press Enter (input is hidden).")
    try:
        key = getpass.getpass("API key: ").strip()
    except (EOFError, KeyboardInterrupt):
        print()
        _err("cancelled, nothing was saved")
        return int(ExitCode.USAGE)
    if not credentials.looks_like_key(key):
        _err("that does not look like an API key (16-512 characters, no spaces); nothing saved")
        return int(ExitCode.USAGE)
    where = credentials.store(name, key)
    if where == "keychain":
        print("Key saved in the operating system's credential store.")
    else:
        hint = (
            "no OS keychain backend is available on this machine"
            if importlib.util.find_spec("keyring") is not None
            else "install one with: pip install 'malscope[keyring]'"
        )
        print(
            f"No credential store was found ({hint}),\n"
            f"so the key is in a file only your account can read: {where}"
        )
    if credentials.lookup(name)[1] == "env":
        print(f"Note: {prov.env} is set in this shell and takes precedence over the saved key.")
    return int(ExitCode.OK)


def _status() -> int:
    backend = credentials.store_backend()
    where = "OS credential store" if backend == "keychain" else str(credentials.credentials_file())
    print(f"storage: {where}")
    for name, prov in credentials.PROVIDERS.items():
        key, source = credentials.lookup(name)
        if key is None:
            print(f"  {name:<11} not set   (malscope auth login --provider {name})")
            continue
        text = _SOURCE_TEXT[source].format(env=prov.env, file=credentials.credentials_file())
        print(f"  {name:<11} {credentials.mask(key):<9} from {text}")
    return int(ExitCode.OK)


def _logout(name: str) -> int:
    prov = credentials.PROVIDERS[name]
    removed = credentials.delete(name)
    if removed:
        print(f"Removed the {name} key from: {', '.join(removed)}")
    else:
        print(f"No stored {name} key found.")
    if credentials.lookup(name)[1] == "env":
        print(f"{prov.env} is still set in this shell.")
    return int(ExitCode.OK)


def run_auth(args: argparse.Namespace) -> int:
    """Dispatch ``auth login|status|logout``."""
    command = getattr(args, "auth_command", None)
    if command == "login":
        return _login(args.provider)
    if command == "logout":
        return _logout(args.provider)
    if command == "status":
        return _status()
    _err("usage: malscope auth {login,status,logout} [--provider PROVIDER]")
    return int(ExitCode.USAGE)
