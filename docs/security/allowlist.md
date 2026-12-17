# Security exceptions (allowlist)

| Field | Value |
|---|---|
| Document | `docs/security/allowlist.md` (RV-02, SEC-30/31/65/73) |
| Owner | AppSec. Changes require a security review. |
| Last updated | 2026-11-02, security fix round (`docs/review/SECURITY_FIX_REPORT.md`) |

Forbidden APIs are enforced by two tools: `ruff` `TID251` (banned-api, `pyproject.toml`) and `tools/seclint.py`. Exception lines in code are marked with `# SEC-ALLOW: <rationale>`. Seclint ignores those lines, but the line must be listed in this table. A `SEC-ALLOW` that is not in the table is rejected in review.

## 1. `SEC-ALLOW` lines (seclint)

| # | File:line | Rule | API | Rationale | Bound / compensating control | Approval |
|---|---|---|---|---|---|---|
| A-1 | `src/malscope/worker/netguard.py:15` | SL011 / TID251 | `import socket` | SEC-05 network guard: the module must be imported to patch the `socket` functions in the worker. It opens no connections. | Only `install()` at worker start-up; the ST-50 test (TST-010) verifies that network access from the worker is refused. | AppSec review (2026-11-02) |
| A-2 | `src/malscope/safety/xml.py:16,23` | SL002 / TID251 | `xml.etree.ElementTree` | ADR-15: the single safe XML factory. Without `defusedxml` the stdlib parser is used. | Byte pre-scan for DTD/ENTITY (including UTF-16), expat handlers raise on DOCTYPE/ENTITY/external, depth ≤ 256, size limit. | ADR-15 + AppSec (RV-15) |
| A-3 | `src/malscope/safety/xml.py:24` | SL002 / TID251 | `xml.parsers.expat` | Same as A-2 (handler installation). | Same as A-2. | ADR-15 + AppSec (RV-15): **defusedxml fallback approved** |
| A-4 | `src/malscope/safety/proc.py` (`wipe_initial_environ`) | SL002 / TID251 | `import ctypes`, `ctypes.string_at`, `ctypes.memset` | SEC-73 / SECBUG-04: `/proc/<pid>/environ` shows the initial environment block. `os.environ.pop` does not change that block. Secret values are zeroed in place inside the block. | Linux only. The block address is taken from `/proc/self/stat` (env_start/env_end), and the content is verified byte by byte with `string_at` before writing. On any mismatch nothing is written. Runs only in the orchestrator, before the sample is read. | This round (SECBUG-04) |
| A-5 | `src/malscope/safety/proc.py` (`_set_not_dumpable`) | SL002 / TID251 | `import ctypes`, `ctypes.CDLL(None)` | SEC-73: `prctl(PR_SET_DUMPABLE, 0)`. No separate library is loaded. `dlopen(NULL)` only resolves symbols of the libc that is already loaded. | Linux only. Silently skipped on error. Loading a `.so` from disk is forbidden (no `find_library`/paths). | This round (SECBUG-04) |

Note: seclint also has its own path allowlist (e.g. `worker/netguard.py` for `socket`, `core/registry.py` for dynamic imports). It lives in `tools/seclint.py` and rests on the same rationale as A-1.

## 2. `noqa` exceptions (ruff, security rules)

| # | File | Rule | Rationale |
|---|---|---|---|
| N-1 | `src/malscope/scoring/providers/anthropic.py` | `TID251` (`urllib.request`), `S310` | SEC-65: network access happens only in the AI provider. Per team rule 2, the stdlib transport is used when the SDK is absent. Only a fixed `https://` URL is accepted and TLS is always verified (`ssl.create_default_context`). **Redirects are refused** (`_NoRedirect`, SECBUG-12). The `x-api-key` header is added with `add_unredirected_header`. Proxy settings are captured before the environment is cleaned (`safety.proc.proxy_settings`). |
| N-2 | `src/malscope/worker/process.py`, `reporting/json_report.py`, `scoring/policy.py`, `scoring/providers/anthropic.py` | `S101` | Type-narrowing `assert`s. They make no security decisions. |
| N-3 | `src/malscope/core/filetypes.py` | `S105` | `"*"` is a type token, not a password. |
| N-4 | `src/malscope/_bootstrap.py` | `PTH109` | `sys.path` hardening must happen before `pathlib` is imported (SECBUG-05). Otherwise modules in the CWD could be loaded. |
| N-5 | `tests/**` | `TID251` (`subprocess`, `urllib.request`), `S603/S105/S106` | Used only in the test harness: SEC-32/72/73 are proven in a real interpreter and redirect refusal is tested with a fake handler. Tests never reach the network. These rules remain in force for product code. |

## 3. Warnings deliberately left in place

- `seclint` SL012 (inline `re.compile`, SEC-16): 224 warnings. All were measured in review (§4.3: ≤ 0.31 s / 64 KB). Moving them into the registry (`safety/regexes.py`) is a structural refactor left for the next round (lead decision). Code added in this round contains no new `re.compile`.

## 4. Change procedure

1. Write the code that needs a new exception with a `# SEC-ALLOW: <SEC-xx rationale>` marker on the relevant line.
2. Add a row to this table: file, rule, API, rationale, bound.
3. Do not merge it without an AppSec review. Afterwards `python tools/seclint.py src` must report 0 errors.
