# Installation

malscope is a command-line tool that analyses suspicious files **without executing them** (static analysis only). The core runs on the Python standard library alone; optional packages extend the coverage of some checks.

## Requirements

- Python **3.11 or later** (3.11, 3.12 and 3.13 are supported)
- Linux or macOS (on Windows, use WSL)
- Code that touches the sample runs in a separate worker process; no extra system dependencies are needed.

## Installing

```bash
git clone https://github.com/oguzpamuk/malscope.git
cd malscope
python3 -m venv .venv
. .venv/bin/activate
pip install .            # core only (stdlib)
pip install ".[full]"    # all optional packages
```

For development use an editable install: `pip install -e ".[dev]"`. On an offline analysis machine, `pip install --no-build-isolation .` needs no network access (setuptools must already be installed).

Optional package groups:

| Extra | Package | What it adds |
|---|---|---|
| `pe` | `pefile` | Alternative backend for PE parsing (a stdlib backend already exists) |
| `office` | `olefile`, `oletools` | Alternative backend for OLE/VBA |
| `dotnet` | `dnfile` | Detailed .NET metadata |
| `lnk` | `LnkParse3` | Detailed LNK fields |
| `yara` | `yara-python` | `GEN-020` (YARA rules). Without it this check is `skipped: missing_dependency` |
| `ai` | `anthropic` | Official SDK. **Not required**: without the SDK malscope calls the Anthropic API over HTTPS with the standard library |
| `xml` | `defusedxml` | Hardened XML parsing (without it, XML containing a DTD is not parsed) |
| `keyring` | `keyring` | `malscope auth login` stores API keys in the OS keychain. Without it they go to a `0600` file in the user config directory |

Missing packages never silently reduce coverage: the affected checks are counted as `skipped` (sub-reason `missing_dependency`) in the report, and the missing package name is printed on the console.

## Verifying

```bash
malscope version          # tool, catalog, Python and optional package status
malscope checks list      # registered checks
```

If you need to run it as a module instead of the command, use `python -I -m malscope ...` (`-I` prevents files in the working directory from being imported). When running from the source tree without installing, `-I` also ignores `PYTHONPATH`, so use `PYTHONPATH=src python -P -m malscope ...` (`-P`: the working directory is not added to `sys.path`).

> **Do not run it from a sample directory (SEC-32).** A plain `python -m malscope` puts the working directory at the front of `sys.path`. If that directory is a folder where a sample archive was unpacked, files there such as `json.py`/`hashlib.py` could run inside the process that holds the API key. malscope removes this directory from `sys.path` at start-up and starts child processes with `PYTHONSAFEPATH=1`. Because the package itself (a `malscope/` folder) could be dropped into the CWD, this is not enough on its own: always use the console script, `-I` or `-P`.

## Security notes

- malscope **never executes** the sample, never unpacks archives to disk and never visits IOCs (URLs, domains).
- Still, do the analysis on an isolated analysis machine; do not keep samples in normal user directories.
- Reports are written with `0600` permissions and report directories with `0700`.
- Do not run as root (SEC-06). A warning is printed when running as root (`--allow-root` silences it). Use a separate, unprivileged analysis account.
- The AI key is read only from an environment variable. After it is read it is removed from the environment and from the process's initial environment block (`/proc/<pid>/environ`). The process produces no core dumps and is `dumpable=0` on Linux. The analysis worker starts only with allow-listed variables (`PATH`, `LANG`, `LC_*`, `TZ`, `TMPDIR` ...). Proxy, AWS and other credentials are not passed to the worker.
- See `docs/security/dependencies.md` for the dependency lock and the Python version baseline.
