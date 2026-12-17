# Dependencies and supply chain (RV-50)

| Field | Value |
|---|---|
| Document | `docs/security/dependencies.md` (RV-50, RV-51, SEC-40) |
| Status | Core: dependency-free (stdlib only). Extras: optional, with minimum versions, **must be locked by the organisation**. |

## 1. Core

`pyproject.toml` → `dependencies = []`. The core installation uses only the CPython standard library, so the supply-chain surface is the Python interpreter itself.

**Python version baseline (SEC-42).** Archive and container parsers (`tarfile`, `zipfile`) come from the stdlib. An interpreter below the baseline version produces the warning `python_runtime_below_security_baseline:<version>` in the report (`malscope.safety.runtime.PYTHON_SECURITY_BASELINE`). The scan is not blocked, because the parsers run in the sandboxed worker:

| Version branch | Minimum patch release |
|---|---|
| 3.11 | 3.11.14 |
| 3.12 | 3.12.12 |
| 3.13 | 3.13.6 |

## 2. Optional extras (minimum versions)

| Extra | Package | Minimum | Use | Note |
|---|---|---|---|---|
| `xml` | `defusedxml` | `>=0.7.1` | `safety/xml.py` (ADR-15) | Without it the stdlib fallback is used (allowlist A-2/A-3). |
| `yara` | `yara-python` | `>=4.5` | GEN-020 | Runs with `includes=False` and `match(timeout=10)`. `yara.load` is forbidden. |
| `ai` | `anthropic` | `>=0.70` | Optional. The stdlib transport is the default (team rule 2). | The SDK's redirect behaviour is not the same as the stdlib transport. The stdlib transport is recommended for enterprise use (SECBUG-12). |
| `pe` | `pefile` | `>=2024.8.26` | **Not used** by the code (ADR-22: stdlib PE parser) | Dead declaration (RV-51). No need to install it. |
| `office` | `olefile`, `oletools` | `>=0.47`, `>=0.60.2` | **Not used** by the code (stdlib CFB/OVBA) | Dead declaration (RV-51). |
| `dotnet` | `dnfile` | `>=0.15` | Not used | Dead declaration. |
| `lnk` | `LnkParse3` | `>=1.5` | Not used | Dead declaration. |

Release decision (RV-50, conditional acceptance): the core is released dependency-free. The extras are **not pinned** and are not offered as a supported configuration. An organisation that installs an extra is responsible for producing its own lock file with the method below.

## 3. Producing a hashed lock file in an enterprise environment

The development environment had no PyPI access, so a hashed lock file **could not be produced** and is not in the repository. The organisation should follow these steps on a trusted build machine with internet access:

```bash
python -m venv .lockenv && . .lockenv/bin/activate
python -m pip install --upgrade pip pip-tools pip-audit
# Only the extras you actually use (e.g. xml + yara):
printf 'defusedxml>=0.7.1\nyara-python>=4.5\n' > requirements.in
pip-compile --generate-hashes --allow-unsafe -o requirements.lock requirements.in
pip-audit -r requirements.lock --require-hashes --strict
```

On the installation target:

```bash
python -m pip install --require-hashes --no-deps -r requirements.lock
python -m pip install --no-deps .          # malscope (core)
```

- Keep the lock file in the organisation's artifact repository and re-audit it with `pip-audit` at least monthly.
- For an offline/air-gapped analysis machine, download the wheels with `pip download --require-hashes -r requirements.lock -d wheels/` and install with `pip install --no-index --find-links wheels/ --require-hashes -r requirements.lock`.
- Do not install extras without a lock file. Do not install unneeded extras (`pe`, `office`, `dotnet`, `lnk`) at all.

## 4. How to run it (SEC-32)

For an installed package use the `malscope` console script or `python -I -m malscope ...`. When running from the source tree (`PYTHONPATH=src`) use `python -P -m malscope ...`: `-I` ignores `PYTHONPATH`, while `-P` only keeps the CWD out of `sys.path`. Details: `docs/user/installation.md`.
