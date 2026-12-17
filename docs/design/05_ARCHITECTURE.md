# malscope: Architecture Design Document

| Field | Value |
|---|---|
| Document | 05_ARCHITECTURE |
| Version | v1.0 (basis for development) |
| Date | 2026-10-30 |
| Owner | Software Architect |
| Readers | Developers (WP-1..WP-5), QA, security, AI engineer, PM, malware analyst |
| Input documents | `01_PRD.md` (**PRD**), `02_CHECK_CATALOG.md` (**CAT**), `03_AI_SCORING.md` (**AIS**), `04_SECURITY.md` (**SEC**), `docs/reference/static_analysis_checklist.md` (**CL**) |
| Code counterpart | The WP-1 interface skeleton under `src/malscope/` (delivered together with this document; §21) |

This document merges the four design documents into a single implementable architecture. Conflicts are resolved by the team lead's decisions (§1) and by additional decisions the architect justifies below (§1.2). Every interface named in the code exists as real Python code under `src/malscope/` and passes `mypy --strict` and `ruff`. If the document and the code disagree, **the code is authoritative** and the document is corrected.

---

## Contents

1. Decision record (ADR summary)
2. Document conflicts and their resolutions
3. Architecture overview
4. Pipeline stages (input/output)
5. Package and directory structure
6. Core data models
7. Check plugin architecture
8. Analyzer (parser) layer
9. Extractor layer and the artifact tree
10. Aggregate / Dedup / Suppression / Correlation
11. Check counting rules and ScanStats
12. Worker isolation, timeouts and limit enforcement
13. Scoring
14. Reporting
15. CLI design
16. Configuration (TOML)
17. Logging and error handling
18. Test strategy
19. Code standards and forbidden-API enforcement
20. Development work packages (WP-1..WP-5)
21. Interface code delivered by WP-1
22. Open issues

---

## 1. Decision Record (ADR Summary)

### 1.1 Team lead decisions (binding)

| ADR | Decision | Counterpart in the architecture |
|---|---|---|
| **ADR-01** | Check IDs use the short form (`PE-005`). A readable second name (`slug`) is optional. | `CheckSpec.id` regex `^[A-Z]{2,4}-\d{3}$`, `CheckSpec.slug` regex in the `PE.SECTION.RWX` form (`core/ids.py`). The names `PE.SECTION.RWX`, `ARCHIVE.ENTRY.PATH_TRAVERSAL` and `CORE.COVERAGE.NO_TYPE_PACK` from the PRD are kept as slugs. The `--enable/--disable` glob matches both. |
| **ADR-02** | Matches from the same check and the same artifact are merged into one finding with multiple pieces of evidence. Suppressed findings are visible in the report but do not enter counts or the score. | Merge key `(check_id, artifact_sha256)`. Evidence is deduplicated by `(form, normalised value)`, at most 20 pieces of evidence per finding. If `Finding.suppressed_by` is set, `Finding.counts == False`; such a finding does not enter `FindingStats.total`, the deterministic score, the AI payload or the floor calculation. The check status stays `hit` (CAT K9). |
| **ADR-03** | `static-structure` is added to the evidence kinds and gets the same score multiplier as `static-code`. | `EvidenceKind` enum: `static-code`, `static-structure`, `decoded-string`, `static-string`, `inferred`. In `weights.toml`, `static-structure = static-code = 1.0`. There is deliberately no `emulated` value. |
| **ADR-04** | AI is on in the default config (`ai.enabled = true`). It runs only if `MALSCOPE_AI_API_KEY` exists. `ANTHROPIC_API_KEY` is used only if `ai.allow_anthropic_env_key = true` in the config. Without a key the deterministic fallback is applied and the reason is written to the report. The CLI has `--no-ai` / `--ai`. | `config/schema.py::resolve_api_key`. The decision table is in §13.2. Without a key, `ai_status = disabled`, `reason = "no_api_key"` and a console warning is shown (it is not silent). `--ai` overrides `enabled=false` in the config but does not remove the key requirement. |
| **ADR-05** | Temperature and top_p are not sent. Reproducibility is provided by the floor rule and the deterministic score. Score `confidence` values are `high`/`moderate`/`low`. | `ProviderRequest` has no sampling parameter field. The `ScoreConfidence` enum takes `high/moderate/low`. Finding-level confidence (`FindingConfidence`, PRD FR-25) stays `low/medium/high`; these are two separate fields. |
| **ADR-06** | If there is a critical finding, the final score is at least 70. If a prompt-injection pattern was detected in the sample, the AI score cannot go below the deterministic score. If the AI and deterministic scores differ by more than 30, a warning is given. | `scoring/policy.py` (§13.6): `F = max(A, T)` and, with injection, `F = max(F, D)`. When `|A − D| > 30`, `warnings += ["score_divergence"]`. Every rule applied is written to the `policy_applied` list. |
| **ADR-07** | Process isolation exists in the MVP. Parsing and analysis code that touches the sample runs in a separate worker process (`multiprocessing`, `spawn`). The worker has no network access and does not see the API key. Results come back as JSON-serialisable dataclasses/dicts; no untrusted objects are transported with pickle. Per-artifact timeouts and hard kills are applied. | `worker/protocol.py` + `core/serde.py` (strict JSON decoding). One worker is opened per root and `send_bytes`/`recv_bytes` are used. The per-artifact watchdog, SIGTERM then SIGKILL, and the **resume** mechanism are in §12. |
| **ADR-08** | For resource limits, PRD NFR-03 is authoritative. | The first block of `safety/limits.py::Limits` matches NFR-03 exactly. The sub-limits from SEC-10 are added. The different values in CAT §7 are invalid. |
| **ADR-09** | The config format is TOML (stdlib `tomllib`). An API key in the config raises an error. | `config/schema.py::assert_no_secrets` scans key names and raises `ConfigError` (exit 2). The YAML in the PRD and the `weights.yaml` / `pricing.yaml` files in AIS become `.toml`. The `yaml` module is on the forbidden API list. |
| **ADR-10** | Optional dependencies: `pefile`, `oletools` (`olefile`), `dnfile`, `LnkParse3`, `yara-python`, `anthropic`. If they are missing, the related checks are `skipped` (reason: `missing_dependency`). The core must be able to run with the stdlib only. | `pyproject.toml` has `dependencies = []` and the extras defined. `core/deps.py` probes package presence with `find_spec`, without running code. `SkipReason.MISSING_DEPENDENCY = "missing_dependency"` (replaces the `dependency_missing` name in the PRD/CAT). |
| **ADR-11** | Python ≥ 3.11. Code, docstrings, CLI/report output and all documentation are in English. | `requires-python = ">=3.11"`, use of `StrEnum`. User and developer guides are kept in English under `docs/user/` and `docs/dev/`. Detection patterns may contain non-English text (e.g. Turkish lure phrases) because they match sample content. |

### 1.2 Architect's additional decisions (proposed with this document; valid unless objected to)

| ADR | Decision | Rationale |
|---|---|---|
| **ADR-12** | Correlation (CMB) checks run in the **orchestrator** process, see only findings and live in the `malscope/correlation/` package. | CMBs do not touch sample bytes and need the findings of the whole subtree. They give consistent results even if the worker is restarted. They do not make the orchestrator import sample-handling code (RV-01). |
| **ADR-13** | Because the core is stdlib-only, Pydantic, Jinja2 and rich are not used. IPC and LLM response validation is done strictly (unknown key → error) with `core/serde.py` + `scoring/validate.py`. The HTML report is produced with `html.escape`, without a template engine. | Consistent with ADR-10. The goals of SEC-53 (autoescape, no sample data in attribute context, CSP) are met just the same without a template engine and are verified by tests (ST-43). |
| **ADR-14** | Checks never parse. Parsed models are **library-independent** frozen dataclasses in `core/parsed.py` (`PeModel`, `OleModel`…). Checks get them with `ctx.model(PE)`. | Shared parsing (FR-22). WP-3/WP-4 can write unit tests by building the model by hand, without waiting for WP-2. If a library such as pefile changes, the checks do not change. |
| **ADR-15** | The single entry point for XML is `safety/xml.py`. It uses `defusedxml` if available. Otherwise it opens only documents **without a DTD** with the stdlib parser; a document containing `<!DOCTYPE` is not parsed and produces an XXE finding. | No entities can be defined in a document without a DTD, so XXE and billion laughs are impossible. This fallback keeps the core stdlib-only. It follows the spirit of SEC-40 but is a `SEC-ALLOW` that needs security approval (§22, A-3). |
| **ADR-16** | Finding IDs (`F-0001`…) are assigned in the aggregate stage in the order `(artifact.depth, artifact.id, check_id)`. The **display** order in reports is by severity. | FR-21 determinism: AI and CMB references bind to stable IDs. |
| **ADR-17** | For the weight values of the deterministic score, **AIS §7.2 is authoritative** (`decoded-string 1.0`, `static-string 0.7`, `inferred 0.5`). The 0.8/0.6/0.4 values in CAT §9.2 are invalid. | CAT §9 itself says "the single source of the algorithm is document 03". The worked example in CAT §9.4 gives SCR-005 20 points instead of 16; the result does not change because of the cap. |
| **ADR-18** | Point source precedence: config `scoring.check_points` → `CheckSpec.score_points` → `weights.toml [rules]` (`rule_ref`) → `severity_default`. `base_source` is written for every row. | AIS (`score_points`) and CAT (`rule_ref`) are supported together (FR-29: the source of the points is written to the report). |
| **ADR-19** | The `meta` (0..+15) category from CAT is added to the score categories. The 4 categories in AIS stay the same. | In CAT §9.3, STR-007 and GEN-014 get `meta` points. |
| **ADR-20** | Verdict values in the report are `malicious`, `suspicious`, `likely_benign`, `inconclusive` and `no_static_evidence`. The last one covers the "no risk-relevant (non-info) findings" case. While `analysis_incomplete = true`, the verdict **cannot** be `likely_benign` or `no_static_evidence`; it becomes `inconclusive`. | FR-31 (the word "clean" is forbidden) and SEC-17 (fail-closed). |
| **ADR-21** | The AI's own `injection_observed = true` statement also triggers the ADR-06 injection rule. | This rule can only move the score **up**, so it is useless to an attacker and widens the protection. |

---

## 2. Document Conflicts and Their Resolutions

| # | Topic | Conflicting sources | Resolution |
|---|---|---|---|
| C-01 | Check ID format | PRD FR-16 `CATEGORY.SUB.NAME` ↔ CAT `FAMILY-NNN` | ADR-01 |
| C-02 | Dedup key | PRD FR-28 "same location" ↔ CAT §5.1 `(check, artifact)` | ADR-02. Locations move into the evidence. |
| C-03 | `static-structure` | CL/AIS `static-code` ↔ CAT `static-structure` | ADR-03. Both values are in the enum and have the same multiplier. |
| C-04 | AI default | PRD S-01 "auto", AIS "auto", SEC-60 "opt-in" | ADR-04. An `ANTHROPIC_API_KEY` defined in the environment for another purpose is not used without explicit permission (`allow_anthropic_env_key`). This meets SEC-60's main concern. |
| C-05 | Temperature and the confidence enum | PRD FR-32/36 ↔ AIS U-1/U-2 | ADR-05 |
| C-06 | Low AI score while injection is present | AIS U-3 (`strict` profile proposal) | ADR-06. Rule S1 from AIS (`injection_no_downgrade`) is taken into the default policy. Rules S2 and S3 stay in the optional `strict` profile. |
| C-07 | Process isolation | PRD R-01 "Phase 2" ↔ SEC-01 "MVP" | ADR-07: in the MVP |
| C-08 | Limit values | CAT §7 ↔ PRD NFR-03 | ADR-08: PRD. On a timeout the result is `skipped:timeout`, not `error`. |
| C-09 | Config format and keys | PRD YAML/warning ↔ AIS TOML ↔ SEC-70 error | ADR-09: TOML, error if a key is found |
| C-10 | Name of the skip sub-reason | PRD/CAT `dependency_missing` ↔ lead decision `missing_dependency` | ADR-10: `missing_dependency`. PRD and CAT updated (QA BUG-19). |
| C-11 | Pydantic, rich, jinja2, pyyaml (PRD NFR-17 proposal) | ADR-10 "core stdlib only" | ADR-13. The core dependency proposal in PRD NFR-17 is invalid. |
| C-12 | Evidence multipliers | CAT §9.2 ↔ AIS §7.2 | ADR-17 |
| C-13 | Where CMBs run | CAT §8.20 "at the end of the check stage" | ADR-12: in the orchestrator, after the first half of aggregate (§10) |
| C-14 | `ai_status` values | PRD FR-35 (4 values) ↔ AIS (+`ok`, `skipped_low_severity`) ↔ SEC-61 (+`redaction_failed`) | All seven values are in the `AIStatus` enum. |
| C-15 | The "clean" verdict ban and the "no findings" case | FR-31 | ADR-20: `no_static_evidence` |
| C-16 | Report file names | SEC-25 `<sha256>.<ext>` ↔ the lead's CLI `--json out` | For a single-file scan the path the user gave is used (the path comes from the user, not from the sample). For a directory scan the output is a directory and file names are `<sha256>.<ext>` (§15). |
| C-17 | XML security and a stdlib-only core | SEC-40 ↔ ADR-10 | ADR-15 |

---

## 3. Architecture Overview

### 3.1 Process model and trust boundaries

```
                 ┌──────────────────────────── Orchestrator process (trusted) ──────────────────────────────┐
  CLI arguments  │  cli ──► config.loader ──► pipeline.orchestrator                                          │
  TOML config ──►│                               │  ▲ WorkerEvent (JSON, ≤16 MB, strict schema)              │
  env (key)      │  secret holder (key)          │  │                                                        │
                 │       │                       ▼  │                                                        │
                 │       │                worker.supervisor ── watchdog (per-artifact / root deadline)      │
                 │       │                       │ spawn(job JSON)          SIGTERM → 2 s → SIGKILL          │
                 │       │                       ▼                                                           │
                 │       │      ┌──────────── Worker process (handles untrusted data) ──────────────┐       │
  Sample file ───┼───────┼────► │ rlimit · clean env · net guard · umask 077 · no core dump         │       │
  (read-only)    │       │      │ intake(open O_NOFOLLOW) → hash → typedetect → extract (BFS)       │       │
                 │       │      │ → analyzers (lazy, once) → check engine (artifact scope)          │       │
                 │       │      └───────────────────────────────────────────────────────────────────┘       │
                 │       │                                                                                   │
                 │       │      pipeline.aggregate → correlation (CMB) → stats → scoring.deterministic       │
                 │       └────► scoring.service → redaction/summary → provider (network only here) ──TLS──►│──► LLM API
                 │                               → policy (floor/injection/divergence)                       │
                 │              reporting (console/json/md/html; sanitised at render) ──► files 0600         │
                 └──────────────────────────────────────────────────────────────────────────────────────────┘
```

**Invariants:**

| # | Invariant | Enforcement |
|---|---|---|
| I-1 | The orchestrator does not read the content of the sample file. Directory scanning uses `lstat`/`scandir`. | import-linter (`pipeline`, `scoring`, `reporting`, `cli` → `analyzers`/`extractors`/`checks` forbidden), RV-01 |
| I-2 | Only JSON travels in the worker → orchestrator direction. Decoding is strict (unknown key → error). | `core/serde.py`, custom lint (`Connection.send/recv` forbidden) |
| I-3 | Network access exists only under `scoring/providers/`. In the worker, socket functions raise an exception. | import-linter + `worker/netguard.py` + ST-50 |
| I-4 | The API key is removed from `os.environ` before the worker is spawned. The worker also cleans its own environ at start-up. | `cli` start-up order (§12.2), ST-68 |
| I-5 | There is exactly one `CheckResult` for every `(registered check, artifact)` pair. This holds even if the worker dies. | `pipeline/stats.py::compute_scan_stats` invariant error, AC-06 |
| I-6 | Every sample- or LLM-derived text goes through the context-appropriate sanitizer **at render time**. The model keeps the raw (truncated) value. | `safety/text.py`, `safety/render.py`, RV-30 |
| I-7 | A limit breach, timeout or crash does not lower the score. The report gets `analysis_incomplete = true`. | ADR-20, SEC-17 |

### 3.2 Layers and dependency direction

```
cli ─► pipeline ─► (worker.supervisor) ─► worker.process ─► analyzers / extractors / checks
 │        │                                             └──► core, safety
 │        ├──► correlation ─► core
 │        └──► scoring ─► core (+ scoring.providers ─► anthropic SDK)
 └──► reporting ─► core, safety.render
core ─► (no upper layer; only safety.limits)
```

The `core` package imports no other malscope package; the only exception is `safety.limits` (the import-linter contract is in `pyproject.toml`).

---

## 4. Pipeline Stages

### 4.1 Stage table

| # | Stage | Process | Module (owner) | Input | Output | Error / limit behaviour |
|---|---|---|---|---|---|---|
| 1 | **Intake** | Orch. + worker | `pipeline/intake.py` (WP-1) | CLI paths | Orch.: `TargetInfo` candidates (`lstat`, filtering of symlinks/FIFOs/devices, `--max-files`). Worker: an fd opened with `O_RDONLY\|O_NOFOLLOW\|O_NONBLOCK\|O_CLOEXEC`, an `S_ISREG` check with `fstat`, a `ByteView` for the root (≤ 512 MB; if exceeded, `truncated` + `LimitEvent`) | A target that cannot be opened is listed in the report and exit 3 is returned (FR-43). Symlinks are skipped (FR-05). |
| 2 | **Hash** | Worker | `pipeline/hashing.py` (WP-1) | `ByteView` | `Hashes` (MD5/SHA1/SHA256; `ssdeep`/`tlsh` optional). imphash etc. are added to `Hashes.extra` after parsing. | SHA256 is the identity. The root's SHA256 is sent both at the start (HELLO) and at the end (FINISHED); if they do not match, `integrity_error` (FR-03). |
| 3 | **TypeDetect** | Worker | `analyzers/typedetect/` (WP-2) | `ByteView`, `display_name`, `type_hint` | `TypeInfo` (`real_type`, confidence, subtype, `claimed_extension`, `secondary_types`) | The extension is not used for the type decision (FR-02). An unrecognised type becomes `unknown`; this is not an error. |
| 4 | **Extract** (recursive) | Worker | `extractors/*` (WP-2) + `pipeline/walker.py` (WP-1) | `Artifact`, `ByteView`, model provider | A stream of `ChildCandidate` → walker: hash, type, dedup (FR-13), depth/count/budget limits, the `ArtifactNode` tree | On a limit breach a `LimitEvent` is written and the child stays in the tree with a `not_analyzed_reason`. On a loop, `cycle=True`. |
| 5 | **Check engine** | Worker (artifact scope) | `pipeline/engine.py` (WP-1), `checks/*` (WP-3/4) | `CheckContext` | One `CheckResult` and a `DraftRecord` list for every registered artifact check | The status decision table is in §7.5. An exception becomes `error`, a timeout becomes `skipped:timeout`. |
| 6 | **Aggregate / Dedup** (+ CMB) | Orch. | `pipeline/aggregate.py`, `pipeline/correlate.py` (WP-1), `correlation/*` (WP-4) | All `ArtifactDone` events | A `Finding` list (merged, suppression applied, IDs assigned), CMB `CheckResult`s, `ScanStats`, `FindingStats`, the IOC list | Synthetic `skipped` results are produced for missing artifacts (I-5). |
| 7 | **Deterministic score** | Orch. | `scoring/deterministic.py` (WP-5) | `ScoringInput` | `ScoreResult` (contribution table, caps, floor) | Always computed; does not fail. |
| 8 | **AI score** | Orch. | `scoring/service.py` + `providers/*` (WP-5) | `ScoringInput`, `ScoreResult` | `AIScoreResult` → `policy` → `ScoringResult` | An AI error does not change the exit code (FR-35). |
| 9 | **Report** | Orch. | `reporting/*` (WP-5) | `Report` | Console, JSON (`malscope.report/1`), Markdown, HTML | Files are written atomically (`.tmp` + `os.replace`) with 0600 permissions. |

### 4.2 Flow inside the worker (per root)

```
walker(root):
  queue ← [root]
  while queue:
      art ← queue.pop_front()                       # BFS → stable artifact IDs
      send ARTIFACT_STARTED(art, "analyze")
      models ← LazyModelProvider(art)               # analyzers on the first ctx.model() call, once
      send ARTIFACT_STARTED(art, "extract")
      for cand in extractors_for(art.real_type):
          child ← hash + typedetect(cand)           # limits: depth, child/artifact count, budget
          node  ← tree.add(...)                     # repeated SHA256 → duplicate=True; ancestor SHA256 → cycle=True
          if new: queue.push(child); send ARTIFACT_DISCOVERED(child, node)
      features ← compute_features(art, children, ancestors, limit_events, parse_errors)
      send ARTIFACT_STARTED(art, "checks")
      results, drafts, iocs ← engine.run_all(art, ctx)
      send ARTIFACT_DONE(...)
      drop models(art)                              # memory
  send FINISHED(root_sha256_end)
```

- Extract runs **before** the checks, so `features.decoded_children_types` and `ctx.children` (e.g. for GEN-017, ARC-003) are ready.
- Analyzers run lazily and their results are memoised; failures are memoised too. If both an extractor and a check use a model, it is still parsed once.

---

## 5. Package and Directory Structure

### 5.1 Full file tree

Files marked `●` were written by WP-1 in this delivery (§21). The others are created by the owning WP.

```
malscope/
├── pyproject.toml ●                       # build, extras, ruff/black/mypy/pytest/import-linter
├── README.md                              # short introduction + installation (WP-5)
├── LICENSE                                # Apache-2.0 (PRD S-12)
├── requirements/                          # hashed lock files (SEC §4.1)
│   ├── core.lock  dev.lock  full.lock
├── .pre-commit-config.yaml                # black, ruff, gitleaks, seclint
├── .github/workflows/
│   ├── ci.yml                             # 3.11/3.12/3.13 × {minimal, full} matrix
│   └── nightly.yml                        # fuzzing (long), live AI tests, pip-audit
├── docs/
│   ├── design/01_PRD.md … 05_ARCHITECTURE.md ●
│   ├── adr/ADR-0001-check-id.md …         # a short ADR for each decision in §1
│   ├── schema/
│   │   ├── report.schema.json             # produced by tools/gen_schema.py; snapshot-tested
│   │   └── finding_summary.schema.json    # AI payload schema (AIS §3.3)
│   ├── security/allowlist.md              # SEC-ALLOW exceptions
│   ├── user/                              # user documentation (WP-5)
│   │   ├── installation.md  usage.md  configuration.md  reading-reports.md  ai-and-privacy.md
│   ├── dev/                               # developer guides
│   │   ├── writing-a-check.md (WP-1)  writing-a-parser.md (WP-2)  testing-guide.md  code-standards.md
│   └── reference/static_analysis_checklist.md
├── src/malscope/
│   ├── __init__.py ●                      # __version__, CATALOG_VERSION
│   ├── __main__.py ●                      # python -I -m malscope
│   ├── testing.py ●                       # make_check_context, DictModelProvider (test helpers)
│   ├── logs.py                            # logging setup, JSON formatter, SecretRedactingFilter (WP-1)
│   ├── core/                              # ── WP-1: frozen contracts ──
│   │   ├── __init__.py ●                  # public API for check authors
│   │   ├── enums.py ●                     # Severity, CheckStatus, SkipReason, EvidenceKind, AIStatus, ExitCode…
│   │   ├── errors.py ●                    # MalscopeError hierarchy
│   │   ├── ids.py ●                       # ID regexes and generators
│   │   ├── filetypes.py ●                 # FileType, groups, EXEC_TYPES, resolve_applies_to
│   │   ├── models.py ●                    # Artifact, Evidence, Finding, CheckResult, ScanStats, Report…
│   │   ├── parsed.py ●                    # PeModel, OleModel, PdfModel… (analyzer output contracts)
│   │   ├── modelkeys.py ●                 # typed model keys PE, OLE, TEXT…
│   │   ├── context.py ●                   # ByteView, CheckContext, CorrelationContext, ScanSettings
│   │   ├── check.py ●                     # @check, CheckSpec, CheckMeta, CheckOutcome
│   │   ├── registry.py ●                  # CheckRegistry, NamedRegistry, discover_checks
│   │   ├── serde.py ●                     # strict JSON <-> dataclass
│   │   └── deps.py ●                      # optional dependency probing
│   ├── config/
│   │   ├── schema.py ●                    # MalscopeConfig, AIConfig, assert_no_secrets, resolve_api_key
│   │   ├── loader.py                      # tomllib + precedence chain + validation (WP-1)
│   │   └── defaults.toml                  # built-in defaults (WP-1)
│   ├── safety/
│   │   ├── limits.py ●                    # Limits (NFR-03), Budget (WP-1)
│   │   ├── text.py ●                      # escape_invisible, display_name, for_log (WP-1)
│   │   ├── regexes.py                     # PatternRegistry: IDed, bounded, windowed regexes (WP-1)
│   │   ├── bounded_io.py                  # inflate_bounded, bounded LZMA/BZ2, bounded b64/hex (WP-2)
│   │   ├── fs.py                          # safe temp directory, write_child (O_EXCL|O_NOFOLLOW, 0600) (WP-2)
│   │   ├── names.py                       # analyze_entry_name → NameFlags (traversal detection) (WP-2)
│   │   ├── xml.py                         # ADR-15 safe XML factory (WP-2)
│   │   ├── defang.py                      # defang/refang (WP-5)
│   │   ├── render.py                      # for_terminal / for_html / for_markdown / for_csv (WP-5)
│   │   └── secrets.py                     # SecretValue, redaction filter patterns (WP-5)
│   ├── worker/                            # ── WP-1 ──
│   │   ├── protocol.py ●                  # WorkerJob, WorkerEvent, ArtifactDone… (IPC contract)
│   │   ├── process.py                     # worker main: harden(), netguard, run the walker, event stream
│   │   ├── netguard.py                    # socket.* → NetworkForbidden (TID251 per-file allow)
│   │   └── supervisor.py                  # spawn, Pipe, watchdog, terminate/kill, resume, event validation
│   ├── pipeline/                          # ── WP-1 ──
│   │   ├── intake.py                      # target list, safe opening (worker-side functions)
│   │   ├── hashing.py                     # Hashes computation (chunked)
│   │   ├── walker.py                      # BFS, artifact tree, dedup, limits
│   │   ├── models_provider.py             # LazyModelProvider (analyzer call + memo + error mapping)
│   │   ├── features.py                    # ArtifactFeatures production
│   │   ├── engine.py                      # check runner: status table, per-check thread timeout
│   │   ├── aggregate.py                   # merging, suppression, ID assignment, ref rewriting
│   │   ├── correlate.py                   # CMB runner (CorrelationContext)
│   │   ├── stats.py ●                     # compute_scan_stats, compute_finding_stats
│   │   ├── iocs.py                        # IOC records from ioc.* pattern evidence, allowlist
│   │   └── orchestrator.py                # end-to-end flow per root, --jobs pool, Report assembly
│   ├── analyzers/                         # ── WP-2 ──
│   │   ├── base.py ●                      # AnalyzerSpec, ModelAnalyzer, TypeDetector, ANALYZERS
│   │   ├── typedetect/__init__.py         # detect(): magic table → subtype → text heuristics → polyglot
│   │   ├── typedetect/magic.py            # CL §3.3.1 signature table (data)
│   │   ├── typedetect/zip_subtype.py      # CL §3.3.2
│   │   ├── typedetect/ole_subtype.py
│   │   ├── typedetect/script_lang.py      # CAT §6.2 scoring
│   │   ├── text.py                        # TextView (CAT §6.4)
│   │   ├── script.py                      # ScriptModel (normalisation, CAT §8.12 preprocessing)
│   │   ├── pe.py  dotnet.py  elf.py
│   │   ├── ole.py  ooxml.py  rtf.py  pdf.py  lnk.py  archive.py  html.py
│   ├── extractors/                        # ── WP-2 ──
│   │   ├── base.py ●                      # ExtractorSpec, ChildCandidate, EXTRACTORS
│   │   ├── decoders.py                    # base64/hex/xor/gzip/char-code pure transforms (SEC-33)
│   │   ├── zip.py  tar.py  gzip.py  iso.py  sevenzip.py  rar.py (listing only)
│   │   ├── ole_streams.py  vba.py  ooxml_parts.py  rtf_objects.py
│   │   ├── pe_resources.py  pe_overlay.py  trailing.py
│   │   ├── pdf_streams.py  pdf_embedded.py
│   │   ├── lnk_cmdline.py  html_scripts.py  encoded_blobs.py
│   ├── checks/                            # artifact-scope checks (imported in the worker)
│   │   ├── __init__.py ●
│   │   ├── gen/  str/  pe/ ●  net/  elf/  # ── WP-3 (group A) ──
│   │   │   └── pe/pe_005_rwx_section.py ● # reference check
│   │   └── off/  rtf/  pdf/  lnk/  scr/  arc/  htm/  win/   # ── WP-4 (group B) ──
│   │       (in each family: _patterns.py, _common.py, <fam>_<nnn>_<name>.py)
│   ├── correlation/                       # ── WP-4: CMB-001..010 (orchestrator) ──
│   │   └── __init__.py ●
│   ├── scoring/                           # ── WP-5 ──
│   │   ├── api.py ●                       # ScoringInput, the Scorer protocol
│   │   ├── service.py                     # orchestration: decision table, FR-33 retry, fallback
│   │   ├── decide.py                      # will the AI run? (ADR-04 table)
│   │   ├── deterministic.py  weights.toml
│   │   ├── summary.py                     # FindingSummary builder (allowlist, ≤32 KB, prioritisation)
│   │   ├── redact.py  injection.py  policy.py  validate.py
│   │   ├── pricing.toml
│   │   ├── prompts/system_v1_0_0.txt  prompts/user_v1_0_0.txt
│   │   └── providers/base.py ●  anthropic.py  mock.py  fallback.py
│   ├── reporting/                         # ── WP-5 ──
│   │   ├── base.py ●                      # the Reporter protocol, REPORTERS
│   │   ├── view.py                        # Report → view model (ordering, filtering)
│   │   ├── console.py  json_report.py  markdown.py  html.py  summary.py  writer.py
│   └── cli/                               # ── WP-5 ──
│       ├── __init__.py ●                  # main() (placeholder for now)
│       ├── app.py                         # argparse tree
│       └── commands/scan.py  checks.py  config.py  version.py
├── tests/
│   ├── conftest.py                        # shared fixtures, assert_security_invariants
│   ├── unit/core/test_contracts.py ●      # WP-1 contract smoke tests
│   ├── unit/{safety,pipeline,worker,analyzers,extractors,scoring,reporting,cli}/
│   ├── checks/<fam>/test_<fam>_<nnn>.py   # positive + negative per check (model and byte level)
│   ├── correlation/test_cmb_<nnn>.py
│   ├── integration/                       # e2e, determinism, counting invariant, offline, resume
│   ├── security/                          # ST-01..ST-70 (SEC §5)
│   ├── property/                          # hypothesis
│   ├── live/                              # pytest -m live (nightly, real API)
│   └── fixtures/
│       ├── builders/ pe.py elf.py ole.py ooxml.py lnk.py pdf.py rtf.py zip.py iso.py text.py
│       ├── build_fixtures.py              # deterministic generation (seed=42, fixed mtime)
│       ├── manifest.toml                  # fixture → expected {check_id: status/severity}
│       └── eicar/                         # separate directory with an AV exclusion defined
└── tools/
    ├── seclint.py                         # additional AST-based security rules (§19.3)
    ├── catalog_sync.py                    # 02_CHECK_CATALOG.md ↔ registry consistency
    ├── new_check.py                       # check + test skeleton generator
    └── gen_schema.py                      # dataclass → JSON Schema
```

### 5.2 Module responsibilities (summary)

| Package | Responsibility | Touches sample bytes? | Network? | Owner |
|---|---|---|---|---|
| `core` | Contracts: enums, models, check API, registry, serde | Only the `ByteView` type (used in the worker) | No | WP-1 |
| `config` | TOML loading, precedence chain, schema validation, secret protection | No | No | WP-1 (AI section WP-5) |
| `safety` | Limits, budget, safe IO/FS/XML/regex, sanitizers, defang | Yes (IO helpers) | No | WP-1/2/5 |
| `worker` | Process isolation, IPC, watchdog, resume | Yes (worker side) | No (guard) | WP-1 |
| `pipeline` | Intake, hash, walker, engine, aggregate, correlation, statistics, orchestration | Worker-side modules yes | No | WP-1 |
| `analyzers` | Type detection and parsed models | Yes | No | WP-2 |
| `extractors` | Child production (archives, OLE, overlay, decoding) | Yes | No | WP-2 |
| `checks` | Artifact-scope checks | Only via `ctx` | No | WP-3/WP-4 |
| `correlation` | CMB checks | No (findings only) | No | WP-4 |
| `scoring` | Deterministic score, AI, redaction, policy | No | Only `providers/` | WP-5 |
| `reporting` | Console/JSON/MD/HTML | No | No | WP-5 |
| `cli` | Arguments, commands, exit codes | No | No | WP-5 |

---

## 6. Core Data Models

All models in this section are **real code** under `src/malscope/core/`. Common rules:

- `@dataclass(frozen=True, slots=True)`. Fields consist only of JSON-safe types: `str`, `int`, `float`, `bool`, `None`, `StrEnum`, `tuple[...]`, `dict[str, ...]`. That way `core/serde.py` can round-trip every model strictly without pickle (ADR-07).
- **No model has a `bytes` field.** Raw bytes exist only inside `ByteView` in the worker. A test verifies that models going to the AI payload have no `bytes` (AIS 3.1, AC-15).
- Strings from the sample are stored **raw but truncated** (evidence ≤ 512 characters). Sanitisation happens at render time (I-6).

### 6.1 Enums (`core/enums.py`)

| Enum | Values | Note |
|---|---|---|
| `Severity` | `info`, `low`, `medium`, `high`, `critical` | `.rank` (0..4), `Severity.max_of(...)` |
| `FindingConfidence` | `low`, `medium`, `high` | Confidence in a finding's correctness (FR-25) |
| `ScoreConfidence` | `high`, `moderate`, `low` | Score confidence (ADR-05) |
| `EvidenceKind` | `static-code`, `static-structure`, `decoded-string`, `static-string`, `inferred` | ADR-03. Has `.rank` and `.default_confidence()` (CAT 3.2). |
| `EvidenceForm` | `import`, `export`, `section`, `segment`, `string`, `field`, `pattern`, `child`, `metric`, `finding_ref`, `bytes`, `code` | The evidence form from CAT 5.2 |
| `CheckStatus` | `passed`, `hit`, `not_applicable`, `skipped`, `error` | `.is_evaluated` is true only for passed and hit |
| `SkipReason` | `missing_dependency`, `disabled_by_config`, `limit_reached`, `timeout`, `parse_failed`, `encrypted`, `unsafe_runtime` | ADR-10. `unsafe_runtime` comes from SEC-42 (TAR on unpatched Python). |
| `ScoreCategory` | `delivery`, `structure`, `capability`, `signature`, `meta` | ADR-19 |
| `CheckScope` | `artifact`, `correlation` | ADR-12 |
| `Priority` | `mvp`, `next` | `next` checks are not registered or counted by default |
| `LocationKind` | `root`, `offset`, `archive_entry`, `disk_image_entry`, `ole_stream`, `ooxml_part`, `vba_module`, `pe_section`, `pe_resource`, `pe_overlay`, `pdf_object`, `rtf_object`, `lnk_field`, `html_element`, `text_line`, `decoded_blob`, `trailing_data` | |
| `LimitName` | NFR-03 and SEC-10 limit names | `LimitEvent.limit` |
| `RiskLevel` | `low` (0-19), `medium` (20-44), `high` (45-69), `critical` (70-100) | `RiskLevel.from_score()` (FR-31) |
| `Verdict` | `malicious`, `suspicious`, `likely_benign`, `inconclusive`, `no_static_evidence` | ADR-20 |
| `AIStatus` | `ok`, `disabled`, `unavailable`, `invalid_response`, `timeout`, `skipped_low_severity`, `redaction_failed` | C-14 |
| `FinalScoreSource` | `ai`, `ai_clamped`, `deterministic_fallback` | FR-34 |
| `ExitCode` | `0` OK, `1` INTERNAL, `2` USAGE, `3` TARGET_FAILED, `10` FAIL_ON_THRESHOLD, `130` INTERRUPTED | FR-43 (+1: internal error) |

### 6.2 FileType and applicability (`core/filetypes.py`)

`FileType` (StrEnum) contains all type IDs from CAT §6.1. Among them are virtual types (`cmdline`, `html_script`, `pdf_js`, `vba_source`) as well as `text` / `unknown`.

| Group | Members |
|---|---|
| `pe_group` | `pe_exe`, `pe_dll`, `pe_driver`, `dotnet` |
| `office` | `ole_office`, `ooxml` |
| `archive` | `zip`, `rar`, `7z`, `cab`, `tar`, `gzip` |
| `diskimage` | `iso`, `vhd`, `vhdx`, `img` |
| `script_group` | Real script types + virtual `cmdline`, `html_script`, `pdf_js` |
| `script_real` / `script_virtual` | The two subsets of `script_group` |
| `markup` | `html`, `svg` |
| `winshortcut` | `url`, `library_ms`, `searchconnector_ms`, `scf`, `msc` |

`applies_to` tokens can be `*`, a group name, a type ID or `!<token>` (exclusion). `resolve_applies_to()` raises an error **at registration time** if it sees an unknown token, so typos are caught in CI. `EXEC_TYPES` and `TYPE_PACK_FAMILIES` (for GEN-021) are defined in the same module.

### 6.3 Artifact models (`core/models.py`)

```python
@dataclass(frozen=True, slots=True)
class Hashes:
    sha256: str; md5: str; sha1: str
    ssdeep: str | None = None; tlsh: str | None = None
    extra: dict[str, str] = {}                      # {"imphash": "..."} after parsing

@dataclass(frozen=True, slots=True)
class TypeInfo:
    real_type: FileType                             # from content; NEVER from the extension (FR-02)
    confidence: FindingConfidence                   # FR-08
    subtype: str | None = None                      # "docm", "pe32+", "xlsm"
    claimed_extension: str | None = None            # ".pdf" (only for deception checks)
    secondary_types: tuple[SecondaryType, ...] = () # polyglot (FR-09): (type, offset)
    reasons: tuple[str, ...] = ()                   # signature IDs

@dataclass(frozen=True, slots=True)
class Location:
    kind: LocationKind
    offset: int | None = None; length: int | None = None
    path: str | None = None                         # stream/part/entry name (display), NEVER an FS path
    section: str | None = None; rva: int | None = None
    object_id: int | None = None; line: int | None = None; resource_id: str | None = None

@dataclass(frozen=True, slots=True)
class ExtractionRecord:                             # FR-12 layer record
    extractor: str; extractor_version: str
    location: Location
    decode_chain: tuple[str, ...] = ()              # ("base64", "gzip") | ("xor:0x5a",)
    name_raw_b64: str | None = None                 # SEC-21 name_raw
    password_used: str | None = None                # FR-14

@dataclass(frozen=True, slots=True)
class Artifact:                                     # unique content (SHA256 = identity)
    id: str                                         # "A-0001" root; BFS discovery order
    hashes: Hashes
    size: int
    type_info: TypeInfo
    name_display: str                               # safety.text.display_name
    depth: int                                      # depth of the first node where it was found
    parent_id: str | None = None
    extraction: ExtractionRecord | None = None
    declared_size: int | None = None                # real size if the root size limit was exceeded
    truncated: bool = False
    # properties: .sha256, .real_type, .is_root

@dataclass(frozen=True, slots=True)
class ArtifactNode:                                 # position in the artifact tree (CL 2.2)
    node_id: str; artifact_id: str; parent_node_id: str | None; depth: int
    path: str                                       # "invoice.zip > Invoice.iso > Invoice.pdf.lnk"
    extraction: ExtractionRecord | None = None
    duplicate: bool = False                         # the same SHA256 was analysed at another node (FR-13)
    cycle: bool = False                             # the same SHA256 in the ancestor chain (SEC-13)
    not_analyzed_reason: SkipReason | None = None   # e.g. limit_reached

@dataclass(frozen=True, slots=True)
class ChildSummary:                                 # an item of ctx.children
    artifact_id: str; sha256: str; real_type: FileType; size: int
    name_display: str; extraction: ExtractionRecord

@dataclass(frozen=True, slots=True)
class LimitEvent:                                   # GEN-022 + analysis_incomplete input
    limit: LimitName; threshold: int; observed: int
    artifact_id: str | None = None; detail: str = ""
```

**Artifact vs. node:** The same content can be found in several places. In that case there is a single `Artifact` and several `ArtifactNode`s. Checks run once per artifact (counting and FR-13 require this). In the report, `Finding.artifact_paths` lists all positions.

### 6.4 Evidence and finding models

```python
@dataclass(frozen=True, slots=True)
class Evidence:
    form: EvidenceForm                    # import|string|field|pattern|child|metric|finding_ref|…
    value: str                            # raw, untrusted; __post_init__ truncates to 512 characters
    kind: EvidenceKind = STATIC_STRING    # score multiplier (ADR-03)
    location: Location | None = None
    pattern_id: str | None = None         # safety.regexes ID
    occurrences: int = 1                  # merged repeat count
    offsets: tuple[int, ...] = ()         # first 5 offsets
    hex_preview: str | None = None        # ≤ 96 characters; NEVER goes to the AI
    raises_severity: bool = False         # evidence that triggered a severity escalation
    truncated: bool = False
    # .dedup_key → (form, whitespace-normalised casefolded value)

@dataclass(frozen=True, slots=True)
class FindingDraft:                       # returned by the check; the engine turns it into a Finding
    evidence: tuple[Evidence, ...]        # ≥ 1 (ValueError if empty)
    severity: Severity | None = None      # None → spec.default_severity
    severity_reason: str | None = None    # MANDATORY if different from the default (FR-27, validated by the engine)
    confidence: FindingConfidence | None = None   # None → from the strongest evidence kind
    evidence_kind: EvidenceKind | None = None     # None → the strongest evidence kind
    title: str | None = None              # spec.title override (English, contains no sample text)
    detail: str | None = None             # English sentence appended to the description
    extra_attack: tuple[str, ...] = ()
    extra_tags: tuple[str, ...] = ()

@dataclass(frozen=True, slots=True)
class Finding:                            # PRD FR-25 + CAT 3.2; produced by Aggregate
    id: str                               # "F-0001" (ADR-16)
    check_id: str; check_version: str; title: str
    severity: Severity; severity_base: Severity
    confidence: FindingConfidence; evidence_kind: EvidenceKind
    score_category: ScoreCategory
    artifact_id: str; artifact_sha256: str
    artifact_paths: tuple[str, ...]       # all tree positions
    evidence: tuple[Evidence, ...]        # ≤ 20, deduplicated
    description: str; recommendation: str
    check_slug: str | None = None
    severity_reason: str | None = None
    location: Location | None = None      # primary location (of the first evidence)
    evidence_total: int = 0; evidence_truncated: bool = False
    attack: tuple[str, ...] = (); references: tuple[str, ...] = (); tags: tuple[str, ...] = ()
    dedup_key: str | None = None          # score dedup group (CAT 9.3)
    rule_ref: str | None = None
    suppressed_by: str | None = None      # ADR-02: set → not counted, not scored
    injection_marker: bool = False        # filled in by scoring/injection
    # .counts → suppressed_by is None

@dataclass(frozen=True, slots=True)
class IOC:                                # FR-40, machine-readable, NOT DEFANGED
    kind: str                             # url|domain|ipv4|ipv6|email|hash|path|registry|mutex
    value: str; artifact_id: str
    finding_ids: tuple[str, ...] = (); first_offset: int | None = None; occurrences: int = 1
```

### 6.5 CheckSpec / CheckMeta / CheckOutcome / CheckResult

```python
@dataclass(frozen=True, slots=True)
class CheckSpec:                          # core/check.py — the check's static metadata (FR-16 + CAT 3.1)
    id: str                               # "PE-005" (ADR-01)
    title: str; description: str          # English; description contains the CL reference
    applies_to: tuple[str, ...]           # ("pe_group",) | ("*",) | ("pe_exe","pe_dll","!dotnet")
    default_severity: Severity
    score_category: ScoreCategory
    checklist_ref: str                           # "4.1" (FR-24)
    recommendation: str
    slug: str | None = None               # "PE.SECTION.RWX"
    attack: tuple[str, ...] = ()
    requires: tuple[str, ...] = ()        # deps.OPTIONAL_PACKAGES keys
    models: tuple[ModelKey, ...] = ()     # (PE,) — resolved by the engine BEFORE run()
    version: str = "1.0.0"
    score_points: float | None = None     # ADR-18 source 2
    rule_ref: str | None = None           # ADR-18 source 3
    dedup_key: str | None = None          # CAT 9.3
    suppresses: tuple[str, ...] = ()      # CAT 5.3
    priority: Priority = MVP
    scope: CheckScope = ARTIFACT
    root_only: bool = False               # chain CMBs
    timeout_s: float | None = None        # default Limits.check_timeout_s (10 s)
    references: tuple[str, ...] = (); tags: tuple[str, ...] = ()
    params: Mapping[str, object] = {}     # default thresholds; config [checks.params."PE-003"] overrides

class CheckMeta: ...                      # JSON-safe projection of CheckSpec (IPC, checks list, report)

@dataclass(frozen=True, slots=True)
class CheckOutcome:                       # return value of the check function
    status: CheckStatus                   # PASSED | HIT | SKIPPED | NOT_APPLICABLE  (ERROR forbidden)
    drafts: tuple[FindingDraft, ...] = () # only with HIT, and mandatory with HIT
    skip_reason: SkipReason | None = None # only with SKIPPED, and mandatory there
    detail: str | None = None
    metrics: Mapping[str, int] = {}       # {"patterns_evaluated": 42, "yara_rules_evaluated": 50}
    # constructors: passed(), hit(*drafts), from_drafts(iter), skipped(reason, detail), not_applicable(detail)

@dataclass(frozen=True, slots=True)
class CheckResult:                        # EXACTLY ONE record per (registered check, artifact) pair
    check_id: str; artifact_id: str
    status: CheckStatus
    skip_reason: SkipReason | None = None # set ⇔ status == SKIPPED (validated by __post_init__)
    detail: str | None = None             # short reason without sample content: "pefile", "timeout 10s"
    duration_ms: int = 0
    finding_ids: tuple[str, ...] = ()     # filled in by Aggregate
    metrics: dict[str, int] = {}
```

### 6.6 Statistics models

```python
@dataclass(frozen=True, slots=True)
class ScanStats:                          # computed by pipeline/stats.py with the rules in §11
    registered_checks: int; artifacts: int
    passed: int; hit: int; not_applicable: int; skipped_total: int; error: int
    skipped_by_reason: dict[str, int] = {}          # {"missing_dependency": 14, "timeout": 1}
    missing_dependencies: tuple[str, ...] = ()      # ("yara-python",)
    by_artifact: tuple[ArtifactStats, ...] = ()
    yara_rules_evaluated: int = 0; patterns_evaluated: int = 0
    # .evaluated = passed+hit · .applicable = evaluated+skipped+error
    # .coverage_ratio = evaluated/applicable · .invariant_holds()

@dataclass(frozen=True, slots=True)
class FindingStats:
    total: int                            # not suppressed
    suppressed: int
    by_severity: dict[str, int]           # {"critical":1,"high":3,…}
    risk_relevant: int                    # not suppressed and not info
```

### 6.7 Score models

```python
@dataclass(frozen=True, slots=True)
class Contribution:                       # a row of the contribution table (AIS 7.3)
    finding_id: str; check_id: str; category: ScoreCategory
    base: float; base_source: str         # config | check_metadata | rule_ref | severity_default
    evidence_kind: EvidenceKind; factor: float; points: float
    note: str | None = None               # "info", "dedup: counted under F-0003", "cap", "negated: critical present"

@dataclass(frozen=True, slots=True)
class CategoryScore:
    category: ScoreCategory; cap_min: int; cap_max: int; raw: float; capped: float

@dataclass(frozen=True, slots=True)
class ScoreResult:                        # deterministic (det-v1.0.0), ALWAYS
    version: str; score: int; raw_total: int
    floor: int; floor_reason: tuple[str, ...]
    risk_level: RiskLevel; verdict: Verdict; confidence: ScoreConfidence
    categories: tuple[CategoryScore, ...]; contributions: tuple[Contribution, ...]
    weights_calibrated: bool = False

@dataclass(frozen=True, slots=True)
class AIScoreResult:                      # result of the AI stage (successful or not)
    status: AIStatus; provider: str; model: str; prompt_version: str
    reason: str | None = None             # "no_api_key" | "--no-ai" | "schema_invalid" | "refusal" | …
    score: int | None = None              # set only when status == ok
    verdict: Verdict | None = None; confidence: ScoreConfidence | None = None
    rationale: str | None = None          # untrusted model output; sanitised + defanged at render
    key_findings: tuple[KeyFinding, ...] = ()
    recommended_actions: tuple[str, ...] = (); limitations: tuple[str, ...] = ()
    injection_observed: bool = False
    attempts: int = 0; latency_ms: int = 0; request_id: str | None = None
    usage: TokenUsage = TokenUsage()
    payload_sha256: str | None = None; payload_bytes: int = 0
    findings_sent: int = 0; findings_omitted: int = 0
    redactions: dict[str, int] = {}; flags: tuple[str, ...] = ()   # output_truncated, output_sanitized…

@dataclass(frozen=True, slots=True)
class ScoringResult:                      # report.scoring
    final_score: int; final_score_source: FinalScoreSource; clamped: bool
    risk_level: RiskLevel; verdict: Verdict; confidence: ScoreConfidence
    deterministic: ScoreResult; ai: AIScoreResult
    floor: int; floor_reason: tuple[str, ...] = ()
    injection_detected: bool = False
    warnings: tuple[str, ...] = ()        # "score_divergence", "analysis_incomplete", "ai_not_used"
    policy_applied: tuple[PolicyAction, ...] = ()   # {code, before, after, reason}
```

### 6.8 Report

```python
@dataclass(frozen=True, slots=True)
class Report:                             # per root; the JSON reporter serialises 1:1
    schema_version: str                   # "malscope.report/1"
    run_id: str; tool: ToolInfo; target: TargetInfo
    started_at: str; finished_at: str; duration_ms: int        # UTC ISO-8601
    artifacts: tuple[Artifact, ...]; tree: tuple[ArtifactNode, ...]
    check_results: tuple[CheckResult, ...]                      # ALL pairs (FR-38)
    findings: tuple[Finding, ...]                               # including suppressed ones
    check_stats: ScanStats; finding_stats: FindingStats
    iocs: tuple[IOC, ...]
    scoring: ScoringResult
    limits_effective: dict[str, int]
    limit_events: tuple[LimitEvent, ...] = ()
    analysis_incomplete: bool = False; incomplete_reasons: tuple[str, ...] = ()
    integrity_error: bool = False
    warnings: tuple[str, ...] = ()
    reference_time: str | None = None     # pinned time for PE-022 (FR-21)
```

`ToolInfo` carries these fields: `tool_version`, `catalog_version`, `python_version`, `dependencies` (package → version/None) and `config_sha256`. `TargetInfo` carries: `name_display`, `name_raw_b64`, `size`, `sha256_before`, `sha256_after`, `mtime_utc` and `zone_identifier`.

---

## 7. Check Plugin Architecture

### 7.1 Principles

1. **One check = one module = one function.** The module path has the form `checks/<family>/<family>_<nnn>_<short_name>.py` (e.g. `checks/pe/pe_005_rwx_section.py`). CMB checks are under `correlation/cmb_<nnn>_<name>.py`.
2. A check is a **pure function**: `run(ctx) -> CheckOutcome`. It keeps no global state, does not access the file system or the network, and does not parse (ADR-14).
3. Pattern lists and helpers shared within a family are in `checks/<family>/_patterns.py` and `_common.py`. Modules starting with an underscore are skipped during discovery, but checks may import them.
4. Expected conditions (encrypted content, dynamic inapplicability) are reported **via the return value**. Exceptions are only for unexpected errors, and the engine turns them into the `error` status.
5. A check never puts sample text into `title`, `description` or `recommendation`; sample data goes only into `Evidence.value` (SEC-51).

### 7.2 Registration: the `@check` decorator and the registry

```python
from malscope.core import check, CheckContext, CheckOutcome   # public API

@check(id="PE-005", slug="PE.SECTION.RWX", title=..., description=..., recommendation=...,
       applies_to=("pe_group",), default_severity=Severity.MEDIUM,
       score_category=ScoreCategory.STRUCTURE, checklist_ref="4.1",
       requires=("pefile",), models=(PE,), dedup_key="section_anomaly", ...)
def pe_rwx_section(ctx: CheckContext) -> CheckOutcome: ...
```

- The decorator builds the `CheckSpec` and validates it with `__post_init__` → `validate()`: ID and slug format, mandatory fields, `applies_to` tokens, `requires` keys, correlation constraints and the `suppresses` format. On an error a `CheckDefinitionError` is raised **at import time**; in CI it is caught during test collection.
- The spec is added to `DEFAULT_REGISTRY`. The function is returned unchanged and marked with `fn.__malscope_spec__`, so it can be unit-tested directly.
- Tests write `@check(registry=CheckRegistry(), ...)` to use an isolated registry.
- **Discovery** (`discover_checks`): the modules under a fixed package list (`CHECK_PACKAGES = ("malscope.checks",)`) are imported **in order** with `pkgutil.walk_packages`. Third-party `malscope.checks` entry points are loaded only if the distribution name is in the `plugins.allow` list (SEC-81). A module name coming from the sample or from free config text is never imported (SEC-31).
- Discovery happens **in the worker**. The orchestrator does not import check modules; instead it uses the `check_catalog: tuple[CheckMeta, ...]` list the worker sends in its HELLO event (SEC-81). The `malscope checks list` command also gets the catalog from a short-lived worker.
- `CheckRegistry.all()` always returns **in ID order** (FR-21). Checks with `priority = next` are not listed or counted by default.
- `validate_suppressions(extra_ids)`: the existence of `suppresses` targets is validated in the orchestrator after the worker catalog and the correlation catalog are merged.

### 7.3 Applicability and dependency declarations

| Declaration | When it is evaluated | Result |
|---|---|---|
| `applies_to` (+ `root_only`) | By the engine, before calling the check | `not_applicable` if it does not match |
| Disabled via config (`--disable`, `checks.disable`) | After applicability | `skipped:disabled_by_config` |
| `requires` (optional packages) | With `deps.is_available()` | If missing, `skipped:missing_dependency`, `detail = "<package>"` |
| `models` (parsed models) | With `ModelProvider.get()`, before `run` | `ParseFailed` → `skipped:parse_failed`; `DependencyMissing` → `skipped:missing_dependency`; `EncryptedContent` → `skipped:encrypted`; `BudgetExceeded` → `skipped:limit_reached` or `timeout` |
| Dynamic inapplicability (e.g. a resource-only DLL in PE-006) | Inside the check | `CheckOutcome.not_applicable("resource-only DLL")`. Counted as `not_applicable`; the invariant holds. |

`requires` declares the check's own need, **independently** of the analyzer's need. If a check has a stdlib fallback (e.g. the minimal LNK parser), `requires` is left empty and the analyzer raises `DependencyMissing` if needed. A check giving a "half" result with a missing library is forbidden: it either runs fully or is `skipped`.

### 7.4 `CheckContext` (everything a check can read)

| Field / method | Description |
|---|---|
| `ctx.artifact` | `Artifact` (type, hashes, name, depth, extraction record) |
| `ctx.node` | The first tree node (`path`, `extraction`) |
| `ctx.real_type`, `ctx.display_name`, `ctx.claimed_extension` | Shortcuts |
| `ctx.model(KEY)` | A parsed model; `KEY` must be declared in `spec.models` |
| `ctx.try_model(KEY)` | Optional enrichment; returns `None` if there is no model (does not fail) |
| `ctx.data: ByteView` | Bounds-checked byte access: `read`, `view`, `head`, `tail`, `find`, `windows(size, overlap, budget)`. Prefer a model whenever possible. |
| `ctx.features: ArtifactFeatures` | `installer`, `signed`, `decoded_children_types`, `ancestor_types`, `container_depth`, `parse_errors`, `limit_events`, `type_pack_available` (CAT §2 "shared features") |
| `ctx.children` | Summaries of direct children (`ChildSummary`) |
| `ctx.settings: ScanSettings` | `params`, `targeting_keywords`, `ioc_allowlist`, `installer_allowlist`, `archive_passwords`, `yara_rule_dirs`, `reference_time_utc` (contains no secrets or AI settings) |
| `ctx.param(name, default)` | Per-check threshold override; the default is used on a type mismatch |
| `ctx.patterns: PatternSource` | `search_text(pattern_id, text, budget)` windowed and bounded regex search; `keywords(list_id)` |
| `ctx.limits`, `ctx.budget` | Call `ctx.budget.check()` in long loops |
| `ctx.log` | Used as `ctx.log.debug("x %s", for_log(v))` (SEC-52) |

### 7.5 The engine's status decision table (`pipeline/engine.py`)

For every artifact, `registry.all(scope=ARTIFACT)` is walked **in ID order**:

| Order | Condition | Result |
|---|---|---|
| 1 | The artifact is "poisoned" (an earlier attempt was killed at this stage, §12.4) | `skipped:timeout`, `detail = "artifact watchdog"` |
| 2 | `not spec.applies(real_type, is_root)` | `not_applicable` |
| 3 | Disabled via config | `skipped:disabled_by_config` |
| 4 | A package in `requires` is missing | `skipped:missing_dependency` |
| 5 | The root budget (deadline or total bytes) is exhausted | `skipped:limit_reached` / `skipped:timeout` |
| 6 | Resolving `spec.models` failed | `skipped:*` depending on the error type (§7.3) |
| 7 | `run(ctx)` exceeded the per-check time (thread + `future.result(timeout)`) | `skipped:timeout`. If the thread is still alive, the worker is marked "dirty" (§12.3). |
| 8 | `SkipCheck` inside `run` | `skipped:<reason>` |
| 9 | `BudgetExceeded` inside `run` | `skipped:limit_reached` (`timeout` if it is a time limit) and a `LimitEvent` |
| 10 | Any other exception, `RecursionError`, `MemoryError` inside `run` | `error`, `detail = "<ExcType>: <for_log(msg)>"` (no traceback) |
| 11 | A `CheckOutcome` was returned | The returned status. For `HIT` the drafts are validated: if `severity != default`, `severity_reason` is mandatory, otherwise `error: invalid_outcome`. The number and length of evidence items are bounded. |

**Determinism:** Checks run sequentially (MVP, NFR-09). Check order does not affect the result, because checks do not read each other's findings; the only layer that does is CMB.

### 7.6 Full example check (reference in the repo: `checks/pe/pe_005_rwx_section.py`)

```python
"""PE-005: RWX section (catalog 8.3). Reference implementation of the check API."""

from __future__ import annotations

from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import EvidenceForm, EvidenceKind, LocationKind, ScoreCategory, Severity
from malscope.core.modelkeys import PE
from malscope.core.models import Evidence, FindingDraft, Location

_RWX = 0x20000000 | 0x40000000 | 0x80000000


@check(
    id="PE-005",
    slug="PE.SECTION.RWX",
    title="Section is readable, writable and executable (RWX)",
    description=(
        "A PE section with READ|WRITE|EXECUTE characteristics indicates "
        "self-modifying code or an unpacking stub; modern compilers do not emit it. "
        "Escalated to high when the RWX section contains the entry point. CL 4.1."
    ),
    recommendation=(
        "Check for packer artefacts (PE-001/PE-003); consider unpacking in an isolated "
        "environment and escalate to reverse engineering."
    ),
    applies_to=("pe_group",),
    default_severity=Severity.MEDIUM,
    score_category=ScoreCategory.STRUCTURE,
    rule_ref="11.3/structure/section_anomaly",
    dedup_key="section_anomaly",
    attack=("T1027.002",),
    requires=("pefile",),
    models=(PE,),
    checklist_ref="4.1",
)
def pe_rwx_section(ctx: CheckContext) -> CheckOutcome:
    """Flag every RWX section; escalate if it holds the entry point."""
    pe = ctx.model(PE)
    evidence: list[Evidence] = []
    ep_in_rwx = False
    for sec in pe.sections:
        if sec.characteristics & _RWX != _RWX:
            continue
        holds_ep = (
            sec.virtual_address
            <= pe.entry_point_rva
            < sec.virtual_address + max(sec.virtual_size, sec.raw_size)
        )
        ep_in_rwx |= holds_ep
        evidence.append(
            Evidence(
                form=EvidenceForm.SECTION,
                value=(
                    f"{sec.name} characteristics=0x{sec.characteristics:08x} "
                    f"entropy={sec.entropy:.2f}"
                ),
                kind=EvidenceKind.STATIC_STRUCTURE,
                location=Location(
                    kind=LocationKind.PE_SECTION, section=sec.name, offset=sec.raw_offset
                ),
                raises_severity=holds_ep,
            )
        )
    if not evidence:
        return CheckOutcome.passed()
    return CheckOutcome.hit(
        FindingDraft(
            evidence=tuple(evidence),
            severity=Severity.HIGH if ep_in_rwx else None,
            severity_reason="RWX section contains the entry point" if ep_in_rwx else None,
        )
    )
```

Model-level unit test (no pefile needed; working in `tests/unit/core/test_contracts.py`):

```python
rwx = PeSection("UPX1", 0x1000, 0x2000, 0x400, 0x2000, 0xE0000020, 7.9)
ctx = make_check_context(FileType.PE_EXE, models={PE: _pe((rwx,))}, check_id="PE-005")
out = pe_rwx_section(ctx)
assert out.status is CheckStatus.HIT and out.drafts[0].severity is Severity.HIGH
```

**Correlation (CMB) check example (skeleton):**

```python
@check(id="CMB-003", title="LNK to LOLBin chain inside a container", scope=CheckScope.CORRELATION,
       root_only=True, applies_to=("*",), default_severity=Severity.CRITICAL,
       score_category=ScoreCategory.DELIVERY, dedup_key="container_exec", checklist_ref="4.11, 9.2", ...)
def cmb_container_lnk_chain(ctx: CorrelationContext) -> CheckOutcome:
    for lnk in ctx.active("LNK-001"):
        ancestors = ...  # is there an archive/diskimage ancestor via ctx.tree?
        support = ctx.active("LNK-002", artifact_ids=frozenset({lnk.artifact_id})) or ...
        if ancestors and support:
            return CheckOutcome.hit(ctx.cite(lnk, *support))
    return CheckOutcome.passed()
```

### 7.7 Adding a new check: step-by-step guide

> This section is a summary of `docs/dev/writing-a-check.md` (the full text is written by WP-1).

1. **Catalog entry:** Add the check to `02_CHECK_CATALOG.md` (ID, type, severity, category, ATT&CK, Lib, CL reference, logic, FP note). The ID is the family's next free number; **IDs are never reused**.
2. **Generate the skeleton:** `python tools/new_check.py PE-041 --slug PE.X.Y`. This command creates `checks/pe/pe_041_<name>.py` and `tests/checks/pe/test_pe_041.py`.
3. **Fill in the spec:** `applies_to`, `default_severity`, `score_category`, `checklist_ref`, `requires`, `models`, `dedup_key`, `suppresses`, `params`. Texts must be in English.
4. **Choose the model you need:** If the field you need is not in `core/parsed.py`, **do not parse in the check**. Open an issue with WP-2 for the model field; as a temporary measure, bounded reads via `ctx.data` are acceptable only for headers/fixed offsets.
5. **Register patterns:** Define regexes in `checks/<family>/_patterns.py` with `PatternRegistry.register("PS_DL_01", r"...", max_len=...)`. Do not use inline `re.compile` (SEC-16). The ReDoS test is applied automatically.
6. **Write `run(ctx)`:**
   - Return a single `FindingDraft`; each match becomes one `Evidence` (ADR-02).
   - If you escalate severity, write a `severity_reason` and mark the triggering evidence with `raises_severity=True`.
   - Call `ctx.budget.check()` in long loops. Do not trust counts from headers (`min(declared, remaining, limit)`).
   - For the patterns counter, use `CheckOutcome.passed(patterns_evaluated=n)`.
7. **Write tests (mandatory):** At least one positive and one negative test (NFR-15).
   - **Model level:** fast and dependency-free with `make_check_context(..., models={PE: PeModel(...)})`.
   - **Byte level:** generate a synthetic file with `tests/fixtures/builders/` and add the expectation to `manifest.toml`. `test_checks_positive_negative.py` runs it.
   - For a threshold check, test one below and one above the threshold.
8. **Local verification:** `ruff check`, `black --check`, `mypy`, `pytest tests/checks/<family>`, `python tools/catalog_sync.py` (registry ↔ catalog consistency).
9. **PR:** Check + tests + catalog update go **in the same PR**. Changes to core files are **not needed** (AC-22). If they are, it is an interface RFC (§20.6).

---

## 8. Analyzer (Parser) Layer

### 8.1 Contract

```python
@dataclass(frozen=True, slots=True)
class AnalyzerSpec(Generic[T]):           # analyzers/base.py
    key: ModelKey[T]                      # e.g. PE → PeModel
    applies_to: frozenset[FileType]
    fn: ModelAnalyzer[T]                  # (AnalyzerInput) -> T
    requires: tuple[str, ...] = ()
    version: str = "1.0.0"

ANALYZERS.register("pe")(AnalyzerSpec(key=PE, applies_to=GROUPS["pe_group"], fn=analyze_pe, requires=()))
```

- **Produced once:** `pipeline/models_provider.py::LazyModelProvider` calls the analyzer at most once per `(artifact, model)` pair. It memoises the result or the error.
- **Error mapping:** `ParseFailed` → dependent checks become `skipped:parse_failed` and `features.parse_errors[model] = short message` is written. This in turn triggers GEN-012's "corrupt/truncated file" finding (FR-22). `DependencyMissing` → `skipped:missing_dependency`.
- **Library-independent model:** The analyzer converts the pefile/olefile object into a `parsed.*Model` dataclass. The `PeModel.native` field is an opaque library handle for rare advanced checks; a check must tolerate it being `None`.
- **Stdlib fallback:** Models without dependencies are always produced: `text`, `script`, `rtf`, `pdf`, `html`, `archive` (zip/tar/gzip/iso). The `pe` analyzer reads the header and section table with stdlib `struct`; full fields such as imports/resources/VersionInfo require `pefile`. Without `pefile` the analyzer raises `DependencyMissing` and PE checks become `skipped:missing_dependency` (consistent with the `Lib: pefile` declarations in CAT). Without `LnkParse3` the `lnk` analyzer uses its minimal stdlib parser (`LnkModel.parser = "stdlib"`).

### 8.2 Analyzer list (MVP)

| Name | Model | Types | Library | Notes / security |
|---|---|---|---|---|
| `typedetect` | `TypeInfo` | all | stdlib | CL §3.3.1 signature table (data file), §3.3.2 ZIP subtype, OLE subtype, XML root element, the `CA FE BA BE` distinction, CAT §6.2 script scoring, polyglot scan (≤ limit) |
| `text` | `TextView` | all | stdlib | ASCII/UTF-16LE string extraction (≤ 200,000 strings, ≤ 4096 characters); BOM/encoding for text types (from the first 64 KB); at most 32 MB |
| `script` | `ScriptModel` | `script_group` | stdlib | Backtick/caret removal, concat folding, char-code decoding (pure; SEC-33) |
| `pe` | `PeModel` | `pe_group` | pefile (+stdlib header) | `fast_load=True`, selective directory parsing, module limits, overlay `memoryview` (SEC-44) |
| `dotnet` | `DotnetModel` | `dotnet` | dnfile | Budget and timeout applied |
| `elf` | `ElfModel` | `elf` | stdlib header (+pyelftools optional) | DWARF is not parsed; `ldd` is never called |
| `ole` | `OleModel` | `ole_office`, `msi` | olefile (+oletools VBA) | `raise_defects`, stream bytes read count against the budget, heavy deobfuscation off (SEC-45) |
| `ooxml` | `OoxmlModel` | `ooxml` | stdlib zipfile + `safety.xml` | External relationships are not resolved (SEC-40) |
| `rtf` | `RtfModel` | `rtf` | stdlib iterative tokenizer | Group depth ≤ 256 |
| `pdf` | `PdfModel` | `pdf` | stdlib bounded tokenizer | Name normalisation, filter chain ≤ 5, stream ≤ 64 MB, xref loop breaking; no pypdf (SEC-46) |
| `lnk` | `LnkModel` | `lnk` | LnkParse3 / stdlib | |
| `archive` | `ArchiveListing` | `archive`, `diskimage` | stdlib (zip/tar/gzip/iso9660), py7zr/rarfile optional | Listing is done before extraction; entry count ≤ 100,000; overlapping entries and LFH/CD mismatches are written to `anomalies` |
| `html` | `HtmlModel` | `markup`, `hta` | stdlib `html.parser` | Never rendered |

### 8.3 Analyzer writing rules (WP-2 checklist)

- Length and count fields from headers are bounded with `min(declared, remaining, limit)` (SEC-14). No `bytearray(n)` is allocated from a declared value.
- Parsing that follows the structure is iterative or depth-bounded (≤ 256). `setrecursionlimit` is not changed.
- `budget.check()` / `budget.consume()` is called in every loop iteration and for every chunk.
- Compressed data is unpacked only with `safety.bounded_io`.
- Bytes → str conversion uses `errors="backslashreplace"` (SEC-49).
- `RecursionError`, `MemoryError`, `ValueError` (int digit limit) and library exceptions are caught and turned into `ParseFailed`.
- For every analyzer, corrupt, truncated and limit-breach unit tests and at least one `hypothesis` fuzz test are written.

---

## 9. Extractor Layer and the Artifact Tree

### 9.1 Contract

```python
@dataclass(frozen=True, slots=True)
class ChildCandidate:                     # extractors/base.py
    record: ExtractionRecord              # extractor, version, Location, decode_chain, name_raw_b64
    name_display: str                     # safety.text.display_name(raw)
    data: bytes                           # bounded; the walker moves large children to disk
    type_hint: FileType | None = None     # cmdline | html_script | pdf_js | vba_source

class Extractor(Protocol):
    def __call__(self, inp: ExtractInput) -> Iterator[ChildCandidate | LimitEvent]: ...
```

An extractor only answers the question "from where and how". Hashing, deduplication, depth, count and budget decisions and building the tree are **in the walker** (WP-1). That way limits are applied in one place and consistently (SEC-13: "extractors do not keep counters themselves").

### 9.2 Extractor list (MVP)

| Extractor | Source type | Child | Security notes |
|---|---|---|---|
| `zip` | zip, ooxml (parts), jar/apk (listing + generic only) | entry contents | `ZipFile.open()` + chunked `read(n)`; the ratio is measured while streaming (>100:1 and >10 MB → the entry is not unpacked, ARC-005); overlapping entries are not unpacked; symlink entries are not read; password list ≤ 10 (SEC-41) |
| `tar` | tar | regular members | The compression layer is unpacked first with `bounded_io`, then an `r|` stream; chunked `extractfile`; links/devices are only recorded; Python version baseline check (SEC-42) |
| `gzip` | gzip | the unpacked stream | Multi-member streams are supported, the budget is counted |
| `iso` | iso | files | Stdlib ISO9660 reader (pycdlib optional); a set of visited extents; the hidden flag goes into the listing (SEC-48) |
| `sevenzip` / `rar` | 7z / rar | 7z: in-memory writer · RAR: **listing only** | RAR content is reported as a `skipped:disabled_by_config` coverage gap (SEC-43) |
| `ole_streams` | ole_office | embedded OLE objects, `Ole10Native` | The stream name goes only into `Location.path` |
| `vba` | ole_office, ooxml (`vbaProject.bin`) | `vba_source` | olevba library API; decompression only |
| `rtf_objects` | rtf | `\objdata` → OLE1 → content | Hex normalisation |
| `pe_resources` / `pe_overlay` | pe_group | resources above the threshold, overlay | `memoryview` slice |
| `trailing` | image, pdf, zip, rar, 7z, gzip, lnk, rtf | data after the format end (GEN-008) | |
| `pdf_streams` / `pdf_embedded` | pdf | `/EmbeddedFile`, `pdf_js` | `inflate_bounded`, filter chain ≤ 5 |
| `lnk_cmdline` | lnk | `cmdline` (target + arguments), appended data | |
| `html_scripts` | html, svg, hta | `html_script` | |
| `encoded_blobs` | every type with a text view | base64/hex/decimal/xor/gzip decoding | Decode layers count towards depth (≤ 8); ≤ 16 MB per block; the `decode_chain` record → evidence kind `decoded-string` |

### 9.3 Walker rules (FR-11..FR-15, SEC-13)

| Rule | Implementation |
|---|---|
| Depth | Child depth is `parent.depth + 1`. If `> max_depth (8)`, the child is **not extracted** (no data is requested); the node is added to the tree with `not_analyzed_reason = limit_reached` and `LimitEvent(DEPTH)` is written. |
| Child count | After 1000 per artifact the extractor iterator is closed and `LimitEvent(CHILDREN_PER_ARTIFACT)` is written. |
| Total artifacts / bytes | `Budget.add_artifact()` / `consume()`; on a breach the BFS stops and the remaining queue gets `not_analyzed_reason = limit_reached`. |
| Repeated content | `seen: dict[sha256, artifact_id]`. For an already seen SHA256 a new node is added with `duplicate=True` and is not analysed again. |
| Loops | If the child's SHA256 is in the ancestor chain, `cycle=True`; it is not analysed. A loop finding is produced on the CMB/ARC side. |
| Large children | A child over 64 MB is written to the worker temp directory with `safety.fs.write_child` (`<sha256>.bin`, 0600, `O_EXCL\|O_NOFOLLOW`), then a `ByteView` is opened with `mmap`. The temp directory is deleted in a `finally` block. |
| Entry names | Kept only in the `name_raw_b64` and `name_display` fields; **never** used as a file system path (SEC-21). Traversal indicators are detected with `safety.names.analyze_entry_name` and become evidence for ARC-001 via `ArchiveListing.entries`. |
| Artifact IDs | Assigned in BFS discovery order (`A-0001` root). Preserved on resume via `WorkerJob.known_artifact_ids` (§12.4). |
| `--keep-extracted DIR` | The walker writes every new artifact as `DIR/<sha256>.bin` (0400) and `<sha256>.json`. The orchestrator verifies that DIR is not inside the scanned path or the report directory (SEC-24). |

---

## 10. Aggregate / Dedup / Suppression / Correlation

This stage runs in the orchestrator, per root (`pipeline/aggregate.py`, `pipeline/correlate.py`).

```
A1  Collect worker events → Artifact, ArtifactNode, CheckResult, DraftRecord, IOC, LimitEvent
A2  Complete missing pairs (I-5):
      - For artifacts that were discovered but got no ARTIFACT_DONE, produce
        CheckResult(skipped:timeout | limit_reached, detail="worker terminated") for all artifact checks
        (inapplicable ones are not_applicable via the static applies_to).
A3  Merge (ADR-02): one ProvisionalFinding per (check_id, artifact_sha256)
      - severity = max(draft severities); severity_reasons are merged
      - evidence is deduplicated by (form, normalised value): occurrences are summed, offsets first 5
      - ordering: raises_severity first, then first offset; ≤ 20 kept, evidence_total written
A4  Suppress (CAT 5.3): if check S suppresses X (S.suppresses ∋ X) and they share an evidence
      value on the same artifact:
        X's overlapping evidence is removed; if X has no evidence left, suppressed_by = S
      Suppression is applied in a single pass, in check_id order, without chaining (deterministic).
A5  Correlation: for every CMB in the correlation registry, for every artifact
      applies + root_only → CorrelationContext(findings = after A4) → CheckOutcome
      Results are added as CheckResults; HITs become ProvisionalFindings (evidence: finding_ref).
      CMBs do NOT see each other's findings (single pass; order-independent).
A6  Assign IDs (ADR-16): sort by (artifact.depth, artifact.id, check_id) → F-0001…
      "<check_id>@<artifact_id>" values in finding_ref evidence are rewritten to F-xxxx.
      CheckResult.finding_ids is filled in.
A7  Build Findings: spec metadata (CheckMeta) + draft → Finding (description = spec.description
      + draft.detail + severity_reason)
A8  IOCs: collected from pattern evidence (ioc.* pattern_ids), allowlist applied,
      ≤ 10,000; finding_ids linked.
A9  ScanStats and FindingStats (pipeline/stats.py); an invariant violation → CountingInvariantError
      (exit 1, "internal error"; the report is still written and contains a warning).
A10 analysis_incomplete = any LimitEvent ∨ skipped:timeout ∨ worker FATAL/kill
      ∨ parse_failed on the expected type; incomplete_reasons are filled in (SEC-17).
```

**Suppression and the score:** A suppressed finding appears in the report under "Suppressed findings". It does not enter `FindingStats.total`, the deterministic score, the floor, the AI payload or the `--fail-on` evaluation (ADR-02). The check status stays `hit` (CAT K9).

---

## 11. Check Counting Rules and ScanStats

### 11.1 Definitions

| Metric | Formula | Note |
|---|---|---|
| `registered_checks` | Registered MVP artifact checks + correlation checks | GEN-020 = 1 regardless of the number of YARA directories |
| `artifacts` | Number of unique artifacts in the report (root + children) | `duplicate` nodes are not counted as artifacts; `not_analyzed` nodes have no artifact |
| **`evaluated`** (headline) | `passed + hit` | The "N checks evaluated" phrase in the console is **only** this number |
| `applicable` | `passed + hit + skipped + error` | |
| `not_applicable` | Inapplicable pairs | Static or dynamic |
| `skipped_total` / `skipped_by_reason` | With a breakdown by sub-reason | `missing_dependencies` lists package names |
| `error` | | |
| `coverage_ratio` | `evaluated / applicable` | Console warning if < 0.90 (FR-19) |
| `yara_rules_evaluated`, `patterns_evaluated` | Sum of `CheckResult.metrics` | Secondary metrics, not used in the headline (CAT K8) |

**Invariant (AC-06):** `passed + hit + not_applicable + skipped_total + error == registered_checks × artifacts`. This equality is checked in `compute_scan_stats` and verified in every integration test.

### 11.2 Rule summary (identical to CAT §4.2)

- **K1** The counted unit is the check ID; internal patterns are not counted.
- **K3** A YARA rule file or directory is a single check.
- **K4** Feature extraction (hashes, type, import list, string extraction) is not a check and is not counted.
- **K6** Counting is per artifact.
- **K7** CMB checks also produce one result per artifact. Chain-scoped CMBs are `not_applicable` outside the root.
- **K9** The check of a suppressed finding counts as `hit`.
- Checks with `priority = next` are not counted as registered (194 checks in the MVP). Checks disabled via config are registered and counted as `skipped:disabled_by_config`.

### 11.3 Where it is computed, and an example

`pipeline/stats.py::compute_scan_stats(results, registered_checks, artifact_ids, artifact_paths, artifact_types, missing_dependencies)` (exists in the code and is tested). The console headline:

```
118 checks evaluated on 4 artifacts (passed 109 · hit 9).
not_applicable 658 · skipped 2 (missing_dependency 2: yara-python) · error 0 · coverage 98.3%
9 findings (excluding 1 suppressed): 1 critical, 3 high, 2 medium, 1 low, 2 info.
```

---

## 12. Worker Isolation, Timeouts and Limit Enforcement

### 12.1 Process model

- `multiprocessing.get_context("spawn")` is used. A **new** worker is opened per root (`--jobs N` → at most N workers at the same time). When the root is done the worker exits; no global state carries over to the next root (T-28).
- `Pipe(duplex=False)` is used for IPC. In the worker → parent direction **only** `send_bytes(serde.dumps(WorkerEvent))` is used, and in the parent `recv_bytes(maxlength=16 MB)` → `serde.loads(WorkerEvent, ...)` (strict). `send`/`recv`, `Queue` and `Pool` return values are forbidden (SEC-04).
- In the parent → worker direction a single `WorkerJob` JSON string is sent as the spawn argument. It contains no secrets, AI settings or environment variables.

### 12.2 Start-up and hardening order

**Orchestrator (CLI start-up):**

1. If not `sys.flags.safe_path`, `""` and the CWD are removed from `sys.path` (SEC-32).
2. Root check: if running as root, exit 2 without `--allow-root`.
3. The config is loaded; `assert_no_secrets` runs.
4. `resolve_api_key()` → the key is put into a `SecretValue`. **`MALSCOPE_AI_API_KEY` and `ANTHROPIC_API_KEY` are deleted from `os.environ`** (SEC-72).
5. Logging is set up: `SecretRedactingFilter` is added, the `httpx`/`anthropic` loggers are pinned to WARNING.
6. `RLIMIT_CORE = 0` is applied.
7. Workers are started. The AI client is created only after all roots are done (or per root, after the workers have been started).

**Worker (`worker/process.py`), before reading sample bytes:**

1. `ANTHROPIC_*`, `MALSCOPE_AI_*`, `OPENAI_*`, `AWS_*` and proxy variables are deleted from `os.environ`.
2. `resource.setrlimit` is applied: `RLIMIT_AS = memory × 1.5`, `RLIMIT_CPU = root_timeout + 30`, `RLIMIT_FSIZE`, `RLIMIT_NOFILE = 256`, `RLIMIT_CORE = 0`. On macOS `RLIMIT_AS` is best-effort and this is written to the report.
3. `os.umask(0o077)`.
4. `worker/netguard.install()`: `socket.socket`, `create_connection`, `getaddrinfo` and `gethostbyname` raise `NetworkForbidden` (SEC-05).
5. `discover_checks(allowed_plugins)`; the analyzer and extractor registries are populated.
6. The HELLO event is sent: `check_catalog`, `dependency_versions`, `root_sha256` (the starting hash).
7. The walker runs (§4.2) and events are streamed.

### 12.3 Timeout layers

| Layer | Where | Duration (default) | Mechanism | Result |
|---|---|---|---|---|
| L1 Cooperative | Worker; parser, extractor and check loops | Root deadline | `Budget.check()` → `BudgetExceeded(ROOT_TIMEOUT)` | `skipped:timeout` |
| L2 Per check | Worker | 10 s (can be changed with `spec.timeout_s`) | The check runs in a single executor thread, the main thread waits with `future.result(timeout)` | `skipped:timeout`. If the thread cannot be recovered the worker becomes **dirty**: the remaining checks of that artifact are written as `skipped:timeout`, `ARTIFACT_DONE` and `FINISHED(incomplete=True)` are sent and the process exits on its own. The orchestrator starts a **resume** for the remaining queue (§12.4). |
| L3 Per-artifact watchdog (ADR-07) | Orchestrator | `artifact_timeout_s = 120` (separately for each phase: analyze, extract, checks) | Set up with `ARTIFACT_STARTED(id, phase)`; monitored with `conn.poll(remaining)` | On expiry `terminate()` (SIGTERM), after 2 s `kill()` (SIGKILL). The artifact is marked `poisoned[sha] = phase` and a resume is started. |
| L4 Root wall-clock | Orchestrator | 300 s (NFR-03) | Root deadline | Hard kill; everything remaining is `skipped:timeout`; `analysis_incomplete` |
| L5 CPU rlimit | Kernel | 330 s | `RLIMIT_CPU` | The worker dies, reported like L4 |

`signal.alarm`-based timeouts are forbidden (SEC-03). If C libraries have their own timeout, it is used (`yara.match(timeout=...)`).

### 12.4 Resume after a hard kill

```
supervisor.run_root(job):
    attempt ← 1; state ← {known_ids, completed, poisoned, events}
    loop:
        spawn worker(job + state)
        consume events until FINISHED | EOF | watchdog kill
        if FINISHED(incomplete=False): break
        if root deadline expired or attempt > max_worker_restarts (3): break
        state.poisoned[current_artifact] ← current_phase      # the phase that was killed
        attempt += 1                                           # new worker, with the remaining queue
    return events
```

The new worker walks again from the root. The checks of artifacts in `completed_sha256` are not run again; they are only extracted for child discovery. Artifact IDs stay the same via `known_artifact_ids`. A `poisoned` artifact is handled according to the phase in which it was killed:

- If it was killed in the `analyze` or `checks` phase, its checks become `skipped:timeout`; if it was killed in the analyze phase, its children are not extracted either.
- If it was killed in the `extract` phase, its children are not extracted and the node gets `not_analyzed_reason = timeout`.

That way a single poisoned artifact does not block the analysis of its sibling artifacts. The report contains `analysis_incomplete = true` and `incomplete_reasons = ["artifact_watchdog:A-0007:extract"]`.

### 12.5 Limit enforcement map

| Limit (NFR-03 / SEC-10) | Enforcement point | Result |
|---|---|---|
| Root size 512 MB | Worker intake (`ByteView` first 512 MB) | `truncated`, `LimitEvent`, GEN-022 + GEN-013 |
| Depth 8 | Walker | §9.3 |
| Children/artifact 1000 | Walker | §9.3 |
| Artifacts/root 5000 | `Budget.add_artifact` | BFS stops |
| Unpacked bytes 2 GB | `Budget.consume` (bounded_io on every chunk) | The stream is cut |
| Ratio 100:1 and 10 MB | `bounded_io` (while streaming) + zip pre-filtering | ARC-005, the entry is not unpacked |
| Root time 300 s | L1 + L4 | §12.3 |
| Check time 10 s | L2 | `skipped:timeout` |
| Memory 2 GB | `RLIMIT_AS`; children over 64 MB to disk | `MemoryError` → check `error` / analyzer `ParseFailed`; resume if the worker dies |
| IPC message 16 MB | `recv_bytes(maxlength)` | The message is rejected, the worker is killed, `analysis_incomplete` |
| Findings 5000/root, evidence ≤ 512, ≤ 20/finding | `Evidence.__post_init__`, aggregate | Truncated, `evidence_truncated` |
| Directory file count 10,000 | Orchestrator intake | Stops, reported |

`Limits.as_dict()` is written to the report as `limits_effective`.

---

## 13. Scoring

AIS is the algorithmic authority on scoring. This section defines the module structure, the differences introduced by the ADRs and the interfaces.

### 13.1 Modules and the entry point

```
scoring/api.py ●         ScoringInput, the Scorer protocol (pipeline ↔ scoring contract)
scoring/service.py       ScoringService.score(inp) -> ScoringResult    # NEVER raises
  ├─ deterministic.py    DeterministicScorer(weights).score(findings, stats) -> ScoreResult
  ├─ decide.py           should_call_ai(cfg, flags, key, inp) -> (bool, AIStatus, reason)
  ├─ injection.py        scan(findings) -> InjectionReport   # BEFORE redaction, on NFKC text
  ├─ summary.py          FindingSummaryBuilder → (payload_json, meta)   # allowlist, ≤ 32 KB
  │    └─ redact.py      ordered masking pipeline (AIS 3.4); final leak check (SEC-61)
  ├─ providers/base.py ● ScoringProvider, ProviderRequest/Response, the ProviderError hierarchy
  │    ├─ anthropic.py   AnthropicProvider (the only place with `import anthropic`)
  │    ├─ mock.py        MockProvider (scripted response/exception list; tests + --ai-provider mock)
  │    └─ fallback.py    turns the deterministic result into texts in the AIScoreResult schema (AIS 7.4)
  ├─ validate.py         strict JSON → LLMScore (unknown field error, ranges, enum normalisation,
  │                      key_findings IDs among the IDs sent; output sanitisation)
  └─ policy.py           apply(det, ai, injection, incomplete) -> ScoringResult
```

### 13.2 AI run decision table (`decide.py`; ADR-04 and AIS 8.1)

Rows are evaluated in order; the first matching row applies.

| # | Condition | AI call | `ai_status` | `reason` | Console |
|---|---|---|---|---|---|
| 1 | `--offline` | No (the provider is never built, no socket is opened) | `disabled` | `offline` | "AI not used (--offline)" |
| 2 | `--no-ai` | No | `disabled` | `--no-ai` | "AI not used (--no-ai)" |
| 3 | `ai.enabled = false` and no `--ai` | No | `disabled` | `config` | "AI not used (configuration)" |
| 4 | No `MALSCOPE_AI_API_KEY` and (`allow_anthropic_env_key = false` or no `ANTHROPIC_API_KEY`) | No | `disabled` | `no_api_key` | **Warning:** "MALSCOPE_AI_API_KEY is not set; the deterministic score was used" |
| 5 | The `anthropic` package is not installed | No | `disabled` | `missing_dependency:anthropic` | Warning |
| 6 | The highest unsuppressed severity in the root is `< ai.min_severity` (default `low`) | No | `skipped_low_severity` | `min_severity` | Info |
| 7 | The circuit is open (5 consecutive errors or an auth error) | No | `unavailable` | `circuit_open` | Warning |
| 8 | Otherwise | **Yes** | `ok` or an error status | | |

The `--ai` flag only disables row 3; the key requirement (row 4) always applies. Giving `--ai` and `--no-ai` together is a usage error (exit 2).

### 13.3 Deterministic scorer (`det-v1.0.0`)

The AIS §7.1 algorithm is applied as is. Differences introduced by the ADRs:

- **Input:** all findings with `Finding.counts == True` (ADR-02). The 32 KB cut is not applied here.
- **Point source (ADR-18):** config `scoring.check_points[check_id]` → `spec.score_points` → `weights.toml [rules][rule_ref]` → `[severity_default]`. `base_source` is written for every row.
- **Multipliers (ADR-03, ADR-17):** `factor = evidence_factor[kind] × confidence_factor[finding.confidence]`. Defaults: `static-code = static-structure = decoded-string = 1.0`, `static-string = 0.7`, `inferred = 0.5`; confidence `high = 1.0`, `medium = 0.85`, `low = 0.6`.
- **Dedup group:** `Finding.dedup_key` (or `check_id` if absent). Within the same `(category, group)` only the highest-scoring finding counts; the others get 0 points with `note = "dedup: counted under F-xxxx"`.
- **Categories and caps (ADR-19):** `delivery [0, 30]`, `structure [0, 30]`, `capability [0, 50]`, `signature [-20, 20]`, `meta [0, 15]`. If there is a critical finding, negative contributions are zeroed.
- **Floor:** If there is an unsuppressed critical finding, `score = max(score, 70)` and `floor_reason` is the IDs of those findings.
- **Verdict (ADR-20):** Derived from the band. If there are no risk-relevant findings it becomes `no_static_evidence`. If `analysis_incomplete`, `likely_benign` and `no_static_evidence` → `inconclusive`.
- **Confidence:** AIS §7.1 step 8 (`high`/`moderate`/`low`).
- The `weights.toml` file ships with the package (`importlib.resources`). It can be overridden via config with `scoring.weights_file`; its schema is validated.

### 13.4 Payload (redaction) and injection detection

- **`injection.py`:** The pattern families from AIS §3.6 (`instruction_override`, `verdict_steering`, `role_spoof`, `delimiter_spoof`, `exfil_request`) are searched for **before** masking, on NFKC-normalised evidence text. The patterns are in the `safety.regexes` registry; the same pattern file is also used by the STR-007 check (single source). It returns the `injection_detected` field and the matching finding IDs. The `Finding.injection_marker` field is filled in the report model (with `dataclasses.replace` after aggregate).
- **Injection counts as "detected" (ADR-06, ADR-21):** (a) an `injection.py` match, **or** (b) an unsuppressed STR-007 finding, **or** (c) `injection_observed = true` in a validated AI response.
- **`summary.py`:** `FindingSummary` is built only from **allowlisted** fields (SEC-61). Raw bytes, hex previews, file paths and full string dumps structurally cannot enter this model. The budget is ≤ 32,768 bytes and is enforced by measurement; prioritisation follows AIS §3.5 (mandatory set: critical findings, floor reasons and injection-marked findings).
- **`redact.py`:** The 13 steps in AIS §3.4 are applied in order. The visibility step in step 1 is **the same implementation** as `safety.text.escape_invisible`. In the final check, if an unmasked RFC1918 IP, `C:\Users\<real name>`, an organisation keyword, `$HOME` or the key value is found in the serialised payload, sending is cancelled: `ai_status = redaction_failed` (fail-closed).
- The payload SHA256 is computed over `summary_json` only (excluding the nonce) and written to the report.

### 13.5 Providers

| Provider | Network | Notes |
|---|---|---|
| `AnthropicProvider` | Yes (only this module) | The AIS §2.2 skeleton is implemented. `output_config.format` (json_schema) and `effort` are sent. **`temperature`, `top_p`, `top_k`, prefill and `tool_choice` are not sent** (ADR-05; tested). Default model `claude-sonnet-5-5`, timeout 60 s, `max_retries = 2`, `cache_control` added to the system prompt. The key is passed to the constructor as a `SecretValue`; the SDK's environment-variable lookup is disabled (the key has already been removed from the environ). |
| `MockProvider` | No | AC-13, AC-14, AC-15 and PI-01..15 tests |
| `FallbackProvider` | No | The text templates in AIS §7.4. `source = fallback` |

There are two retry layers in `ScoringService`. Transport retries are in the SDK. The content retry (FR-33) happens at most once and uses the fixed `retry_note` text. AI time per file can be at most `2 × timeout`. The circuit breaker works according to AIS §9.1.

### 13.6 Final score policy (`policy.py`; ADR-06)

```
input: D (ScoreResult), A (AIScoreResult), inj (bool), incomplete (bool)
T = 70 if any(counted critical) else 0                 # floor
if A.status != ok:
    F = D.score; source = deterministic_fallback
else:
    F = A.score; source = ai
    if F < T:              F = T; clamped = True; source = ai_clamped; log(floor_clamp)
    if inj and F < D.score: F = D.score; clamped = True; source = ai_clamped; log(injection_no_downgrade)
    if |A.score - D.score| > 30: warnings += score_divergence          # does not change F
F = clamp(F, 0, 100)                                                   # range_clamp (defensive)
verdict = band(F); kept if the AI chose inconclusive and F < 70
if incomplete and verdict ∈ {likely_benign, no_static_evidence}: verdict = inconclusive (incomplete_no_benign)
if no risk-relevant finding and not incomplete: verdict = no_static_evidence
confidence = A.confidence if A.ok else D.confidence ; incomplete → at most moderate
```

Every rule applied is recorded as `PolicyAction{code, before, after, reason}`. The optional `strict` profile (`ai.policy_profile = "strict"`) adds rules S2 (`downward_divergence_clamp`) and S3 (`benign_requires_trust`) from AIS; it is not the default profile.

**Acceptance test cases (WP-5):** critical + AI 10 → F = 70, `ai_clamped`. Injection + D = 55, AI 20 → F = 55, `ai_clamped`, `score_divergence`. No injection + D = 55, AI 20 → F = 20, `score_divergence`. AI 30, D = 55 → no warning (threshold `> 30`).

---

## 14. Reporting

### 14.1 Common rules

- Reporters take the `Report` object and return text (`Reporter.render`). Writing to disk is in `reporting/writer.py`: a `.tmp` file + `os.replace`, files 0600, directory 0700 (SEC-25).
- Every sample- or LLM-derived value goes through the context-appropriate function **at render time** (`safety/render.py`). malscope's own fixed texts (title, description, recommendation) are not sanitised, but they also contain no sample data.
- IOCs are defanged in all human-readable outputs (`safety/defang.py`). The `iocs[].value` field in JSON stays raw, but it is a separate field and is not copied into human-readable parts (SEC-55).
- `--min-severity` only filters the **display**; counts and the score do not change (FR-42).
- The word "clean" never appears in any report template. If there are no findings, the phrase "no malicious evidence found within the static scope" and the coverage ratio are written (AC-28; the test does a word search).
- The AI rationale is shown with the label "AI rationale (model output; not verified)", visually separated from malscope texts (SEC-63).

### 14.2 Console (`console.py`)

- Rich is not used (ADR-13). ANSI colour codes are applied only to malscope's own fixed texts, and only when there is a TTY and `--no-color` was not given. Sample data is turned into visible escapes with `for_terminal()`; this function neutralises ESC, CSI, OSC, `\r`, BS, DEL, bidi and zero-width characters. Sanitisation is applied with colour off as well.
- The content is as in the PRD §7 draft: target, SHA256, real type, artifact tree (≤ 30 lines), the check headline (§11.3), finding counts, the first 10 findings (by severity), the score line (AIS §5.4 format), verdict, rationale, recommendation, warnings (coverage < 90%, AI not used + reason, limit exceeded, `analysis_incomplete`, `score_divergence`) and report paths.

### 14.3 JSON (`json_report.py`)

- Serialised with `serde.to_jsonable(report)`; `ensure_ascii = True`, `sort_keys = True`, 2-space indentation.
- `schema_version = "malscope.report/1"`. The JSON Schema is in `docs/schema/report.schema.json`; `tools/gen_schema.py` generates it from the dataclasses and it is protected by a snapshot test. Adding a field is a minor change; removing or renaming a field is a major change.
- Determinism (FR-21, AC-11): in `--no-ai` mode, byte-identical output is produced apart from the time fields (`started_at`, `finished_at`, `duration_ms`, `CheckResult.duration_ms`, `run_id`). The determinism test compares after normalising these fields.
- Additional `summary.json` (directory scans, FR-41): per file the report SHA256, type, finding counts and final score; in descending order of score.

### 14.4 Markdown (`markdown.py`) and HTML (`html.py`)

- **Sections (FR-39):** BLUF summary, sample identity, artifact tree, findings table and details (evidence, location, rationale, recommendation), suppressed findings, ATT&CK list, IOC list (defanged), score explanation (category breakdown and contribution table, floor, policy records, AI rationale), coverage and limitations (skipped/errored checks, missing packages, limit events) and the statement "method: static analysis only; the sample was not executed".
- **Markdown (SEC-54):** Sample values are placed in code spans; the backtick length is chosen dynamically. `|`, `<`, `>`, `[`, `]`, `!`, `\` are escaped. `[..](..)` or `![..](..)` are never used with sample data.
- **HTML (SEC-53, ADR-13):** A single file, no template engine; the HTML is built in a string builder with `html.escape`. Sample values appear **only in element text content** (never in attribute, URL, `<script>` or `<style>` context). There are no external resources and no clickable external links. Styles are inline. These meta tags are present:
  `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src 'none'; script-src 'none'; base-uri 'none'; form-action 'none'">` and `<meta name="referrer" content="no-referrer">`.

### 14.5 Example JSON output (abridged)

```json
{
  "schema_version": "malscope.report/1",
  "run_id": "7f3c2a9e5b1d4c08",
  "tool": {
    "tool_version": "0.1.0", "catalog_version": "2026.10", "python_version": "3.13.1",
    "dependencies": {"anthropic": "0.71.0", "dnfile": null, "LnkParse3": "1.5.0", "oletools": "0.60.2",
                     "olefile": "0.47", "pefile": "2024.8.26", "yara-python": null},
    "config_sha256": "3b9a…e10c"
  },
  "target": {"name_display": "invoice_2026.zip", "name_raw_b64": "aW52b2ljZV8yMDI2LnppcA==",
             "size": 1887436, "sha256_before": "9f3e5c…a41b", "sha256_after": "9f3e5c…a41b",
             "mtime_utc": "2026-10-28T09:14:02Z", "zone_identifier": null},
  "started_at": "2026-10-30T10:00:00Z", "finished_at": "2026-10-30T10:00:04Z", "duration_ms": 4210,
  "reference_time": "2026-10-30T10:00:00Z",
  "artifacts": [
    {"id": "A-0001", "depth": 0, "parent_id": null, "name_display": "invoice_2026.zip", "size": 1887436,
     "hashes": {"sha256": "9f3e5c…a41b", "md5": "…", "sha1": "…", "ssdeep": null, "tlsh": null, "extra": {}},
     "type_info": {"real_type": "zip", "confidence": "high", "subtype": null, "claimed_extension": ".zip",
                   "secondary_types": [], "reasons": ["magic:zip_lfh"]},
     "extraction": null, "declared_size": null, "truncated": false},
    {"id": "A-0003", "depth": 2, "parent_id": "A-0002", "name_display": "Invoice.pdf.lnk", "size": 2318,
     "hashes": {"sha256": "c1d2…77aa", "md5": "…", "sha1": "…", "ssdeep": null, "tlsh": null, "extra": {}},
     "type_info": {"real_type": "lnk", "confidence": "high", "subtype": null, "claimed_extension": ".lnk",
                   "secondary_types": [], "reasons": ["magic:lnk_clsid"]},
     "extraction": {"extractor": "iso", "extractor_version": "1.0.0",
                    "location": {"kind": "disk_image_entry", "path": "/Invoice.pdf.lnk", "offset": 92160,
                                 "length": 2318, "section": null, "rva": null, "object_id": null,
                                 "line": null, "resource_id": null},
                    "decode_chain": [], "name_raw_b64": "SW52b2ljZS5wZGYubG5r", "password_used": null},
     "declared_size": null, "truncated": false}
  ],
  "tree": [
    {"node_id": "N-0001", "artifact_id": "A-0001", "parent_node_id": null, "depth": 0,
     "path": "invoice_2026.zip", "extraction": null, "duplicate": false, "cycle": false, "not_analyzed_reason": null},
    {"node_id": "N-0003", "artifact_id": "A-0003", "parent_node_id": "N-0002", "depth": 2,
     "path": "invoice_2026.zip > Invoice.iso > Invoice.pdf.lnk", "extraction": {"…": "…"},
     "duplicate": false, "cycle": false, "not_analyzed_reason": null}
  ],
  "check_results": [
    {"check_id": "GEN-002", "artifact_id": "A-0003", "status": "hit", "skip_reason": null, "detail": null,
     "duration_ms": 0, "finding_ids": ["F-0004"], "metrics": {}},
    {"check_id": "GEN-020", "artifact_id": "A-0003", "status": "skipped", "skip_reason": "missing_dependency",
     "detail": "yara-python", "duration_ms": 0, "finding_ids": [], "metrics": {}},
    {"check_id": "PE-005", "artifact_id": "A-0003", "status": "not_applicable", "skip_reason": null,
     "detail": null, "duration_ms": 0, "finding_ids": [], "metrics": {}}
  ],
  "findings": [
    {"id": "F-0003", "check_id": "LNK-001", "check_slug": null, "check_version": "1.0.0",
     "title": "Shortcut target is a LOLBin or script interpreter",
     "severity": "high", "severity_base": "high", "severity_reason": null,
     "confidence": "high", "evidence_kind": "static-structure", "score_category": "capability",
     "artifact_id": "A-0003", "artifact_sha256": "c1d2…77aa",
     "artifact_paths": ["invoice_2026.zip > Invoice.iso > Invoice.pdf.lnk"],
     "location": {"kind": "lnk_field", "path": "TARGET", "offset": null, "length": null, "section": null,
                  "rva": null, "object_id": null, "line": null, "resource_id": null},
     "evidence": [{"form": "field", "value": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                   "kind": "static-structure", "location": null, "pattern_id": null, "occurrences": 1,
                   "offsets": [], "hex_preview": null, "raises_severity": false, "truncated": false}],
     "evidence_total": 1, "evidence_truncated": false,
     "description": "The shortcut launches a command interpreter instead of opening a document. CL 4.10.",
     "recommendation": "Inspect the command line child (cmdline) and escalate to dynamic analysis.",
     "attack": ["T1204.002", "T1218"], "references": ["CL 4.10"], "tags": ["capability", "lnk"],
     "dedup_key": "lolbin_exec", "rule_ref": "11.3/capability/download_cradle",
     "suppressed_by": null, "injection_marker": false},
    {"id": "F-0009", "check_id": "STR-011", "title": "LOLBin / proxy execution strings", "severity": "medium",
     "artifact_id": "A-0004", "suppressed_by": "SCR-006", "…": "…"}
  ],
  "check_stats": {
    "registered_checks": 194, "artifacts": 6,
    "passed": 1031, "hit": 12, "not_applicable": 113, "skipped_total": 18, "error": 0,
    "skipped_by_reason": {"missing_dependency": 14, "parse_failed": 4},
    "missing_dependencies": ["yara-python"],
    "by_artifact": [{"artifact_id": "A-0001", "path": "invoice_2026.zip", "real_type": "zip",
                     "evaluated": 49, "hit": 1, "skipped": 1, "error": 0, "not_applicable": 143}],
    "yara_rules_evaluated": 0, "patterns_evaluated": 1843
  },
  "finding_stats": {"total": 12, "suppressed": 1,
                    "by_severity": {"critical": 2, "high": 3, "medium": 4, "low": 2, "info": 1},
                    "risk_relevant": 11},
  "iocs": [{"kind": "url", "value": "https://payload.example.invalid/a.ps1", "artifact_id": "A-0005",
            "finding_ids": ["F-0001"], "first_offset": 118, "occurrences": 1}],
  "scoring": {
    "final_score": 87, "final_score_source": "ai", "clamped": false,
    "risk_level": "critical", "verdict": "malicious", "confidence": "high",
    "floor": 70, "floor_reason": ["F-0001", "F-0002"], "injection_detected": false,
    "warnings": [], "policy_applied": [],
    "deterministic": {
      "version": "det-v1.0.0", "score": 85, "raw_total": 85, "floor": 70, "floor_reason": ["F-0001", "F-0002"],
      "risk_level": "critical", "verdict": "malicious", "confidence": "high", "weights_calibrated": false,
      "categories": [{"category": "delivery", "cap_min": 0, "cap_max": 30, "raw": 45.0, "capped": 30.0},
                     {"category": "capability", "cap_min": 0, "cap_max": 50, "raw": 55.0, "capped": 50.0},
                     {"category": "signature", "cap_min": -20, "cap_max": 20, "raw": 5.0, "capped": 5.0}],
      "contributions": [{"finding_id": "F-0001", "check_id": "SCR-005", "category": "capability", "base": 20.0,
                         "base_source": "rule_ref", "evidence_kind": "decoded-string", "factor": 1.0,
                         "points": 20.0, "note": "floor_reason"}]
    },
    "ai": {
      "status": "ok", "provider": "anthropic", "model": "claude-sonnet-5-5",
      "prompt_version": "malscope-score-v1.0.0", "reason": null,
      "score": 87, "verdict": "malicious", "confidence": "high",
      "rationale": "F-0001 is a decoded PowerShell download-and-execute chain inside an ISO-delivered LNK (F-0003, F-0005)…",
      "key_findings": [{"id": "F-0001", "direction": "increases_risk", "weight": "major",
                        "contribution": "Decoded download+execute chain meets the CL 11.2 override standard."}],
      "recommended_actions": ["Start IR procedure", "Block listed (defanged) IOCs"],
      "limitations": ["14 checks skipped: yara-python missing"],
      "injection_observed": false, "attempts": 1, "latency_ms": 2900, "request_id": "req_…",
      "usage": {"input_tokens": 7400, "output_tokens": 950, "cache_read_input_tokens": 2100,
                "cache_creation_input_tokens": 0},
      "payload_sha256": "5b1e…", "payload_bytes": 21544, "findings_sent": 12, "findings_omitted": 0,
      "redactions": {"email": 0, "user_path": 1, "internal_ip": 0, "org": 1}, "flags": []
    }
  },
  "limits_effective": {"max_root_size": 536870912, "max_depth": 8, "max_children_per_artifact": 1000,
                       "max_artifacts_per_root": 5000, "max_total_unpacked_bytes": 2147483648,
                       "max_compression_ratio": 100, "root_timeout_s": 300, "check_timeout_s": 10, "…": 0},
  "limit_events": [],
  "analysis_incomplete": false, "incomplete_reasons": [],
  "integrity_error": false, "warnings": []
}
```

The relevant part of the `scoring` block when the AI is not used:

```json
"final_score": 85, "final_score_source": "deterministic_fallback", "clamped": false,
"ai": {"status": "disabled", "provider": "fallback", "model": "deterministic",
       "prompt_version": "malscope-score-v1.0.0", "reason": "no_api_key", "score": null, "…": "…"},
"warnings": ["ai_not_used"]
```

---

## 15. CLI Design

The CLI is written with stdlib `argparse` (ADR-10). The entry point is the `malscope = malscope.cli:main` console script (SEC-32).

```
malscope scan PATH [PATH ...]
    [--json OUT] [--md OUT] [--html OUT]       # Single file: OUT is a file path.
                                               # Several targets/directories: OUT is a directory → OUT/<sha256>.json|md|html
    [-o, --out-dir DIR]                        # Default directory when format flags are given without a path (./malscope-reports)
    [--no-ai | --ai]                           # ADR-04
    [--offline]                                # All network off (including AI)
    [-c, --config FILE]                        # TOML (ADR-09)
    [--max-depth N] [--max-file-size SIZE] [--timeout SEC] [--max-files N]
    [--enable GLOB]... [--disable GLOB]...     # ID or slug glob (ADR-01)
    [--yara-rules DIR]...
    [--min-severity info|low|medium|high|critical]   # display only
    [--fail-on low|medium|high|critical]             # finding severity threshold → exit 10
    [--keep-extracted DIR] [--jobs N]
    [--ai-provider anthropic|mock] [--debug-ai-payload FILE]
    [--follow-symlinks] [--allow-root] [--allow-unpatched-python]
    [-v | -vv] [-q] [--log-format text|json] [--no-color]
malscope checks list [--type TYPE] [--family FAM] [--all] [--format table|json]
malscope checks show CHECK_ID_OR_SLUG
malscope config show [--format toml|json]      # secrets are shown only as set/not set
malscope config validate FILE
malscope version                               # tool, catalog, Python, optional dependency status
```

### 15.1 Exit codes (FR-43)

| Code | Meaning |
|---|---|
| `0` | All targets were analysed. Check `error`s, the `analysis_incomplete` state and AI errors do not change the exit code. |
| `1` | Internal error (unexpected exception, counting invariant violation). The report is still written if possible. |
| `2` | Usage or configuration error: no scannable target (all given paths are missing/unreadable/skipped; QA BUG-01), an invalid argument, a TOML schema error, a secret key in the config, `--keep-extracted` inside the scanned directory, `--ai` together with `--no-ai`, running as root. |
| `3` | At least one target could not be analysed: a path given on the command line does not exist, is unreadable, or is a symlink or special file without `--follow-symlinks`; it could not be opened, an `integrity_error` occurred or the worker crashed before the root started. |
| `10` | The `--fail-on SEV` threshold was exceeded: at least one unsuppressed finding has severity `SEV` or above (PRD AC-25; QA BUG-08 decision, the `risk_level` of the final score is not used). |
| `130` | User cancellation (SIGINT). Temp cleanup is performed. |

If several conditions apply, the precedence is `2 > 1 > 3 > 10 > 0` (130 is always itself).

### 15.2 Execution order (`commands/scan.py`)

`args → config (CLI > env > --config > ~/.config/malscope/config.toml > defaults) → security pre-checks (root, temp_root, keep-extracted, Python patch version) → key resolution and environ cleanup → intake (target list) → orchestrator (--jobs) → per root: supervisor → aggregate → scoring → reporters → writer → console summary → summary.json → exit code`.

---

## 16. Configuration (TOML)

Source precedence (FR-44): CLI > `MALSCOPE_*` env > `--config FILE` > `~/.config/malscope/config.toml` > the built-in `config/defaults.toml`. No config is loaded automatically from the scanned directory or the CWD (SEC-80). Unknown keys and type errors result in exit 2 (FR-47). A warning is given if the config file is writable by group or others.

```toml
# ~/.config/malscope/config.toml  (example)
[limits]                      # PRD NFR-03 (ADR-08)
max_root_size = 536870912
max_depth = 8
root_timeout_s = 300
check_timeout_s = 10
artifact_timeout_s = 120

[checks]
enable = []
disable = ["GEN-006"]
archive_passwords = ["infected", "malware", "virus"]
yara_rule_dirs = ["/opt/rules/malscope"]

[checks.params."PE-003"]
min_entropy = 7.2

[checks.severity]              # per-check severity override (FR-45)
"GEN-006" = "info"

[scoring]
policy_profile = "prd"         # prd | strict
[scoring.check_points]         # ADR-18 source 1
"PE-010" = 20

[ai]                           # ADR-04/05
enabled = true                 # default; fallback if there is no key
allow_anthropic_env_key = false
provider = "anthropic"
model = "claude-sonnet-5-5"
effort = "medium"
timeout_s = 60
max_payload_bytes = 32768
min_severity = "low"
# NO temperature / top_p fields (ADR-05). If an api_key field is written: exit 2 (ADR-09)

[redaction]
enabled = true
org_keywords = ["acmecorp"]
internal_domains = ["corp.acme.example"]

[targeting]
keywords = ["acmecorp"]

[ioc]
allowlist = ["intranet.acme.example"]

[report]
formats = ["console", "json"]
out_dir = "./malscope-reports"

[plugins]
allow = []                     # third-party check distributions (SEC-81)

[paths]
temp_root = ""                 # empty → $XDG_RUNTIME_DIR/malscope or the system temp (0700 check)
```

Environment variables:

- `MALSCOPE_AI_API_KEY` (secret; env only).
- `ANTHROPIC_API_KEY` (secret; used only if `allow_anthropic_env_key = true`).
- `MALSCOPE_OFFLINE=1`, `MALSCOPE_NO_AI=1`, `MALSCOPE_CONFIG=path`, `MALSCOPE_LOG_FORMAT=json`.
- `MALSCOPE_REDACTION_KEY` (secret; HMAC, SEC-74).

---

## 17. Logging and Error Handling

### 17.1 Logging (`malscope/logs.py`)

- Logs are written to stderr; the report goes to stdout or a file. Formats are `text` (default) and `json` (one object per line, `ensure_ascii = True`). Levels: WARNING (default), `-v` INFO, `-vv` DEBUG (FR-48).
- Every record carries these fields: `ts` (UTC), `level`, `run_id`, `stage`, `artifact` (short SHA256), `check_id`, `msg` (FR-49). Context fields are carried with `contextvars`.
- **Worker logs:** The worker does not use its own logger. It sends logs as `WorkerEvent`s of type `LOG` (≤ 120 characters, `for_log` applied). The orchestrator re-emits them from its own logger. That way there is a single formatter and a single redaction filter.
- **Hygiene (SEC-52):** Calls have the form `log.info("entry %s", for_log(v))`; sample text is never used as a format string. The formatter defangs IOCs. `SecretRedactingFilter` replaces known secrets and the `sk-ant-…`, `Authorization:`, `x-api-key:` patterns with `<redacted>` in the message, arguments and exception text. The `httpx`, `httpcore` and `anthropic` loggers are pinned to WARNING; `-vv` does not lower them to DEBUG.
- Stage durations are logged at INFO level. The full AI payload is written only when `--debug-ai-payload FILE` is given, to a separate file with 0600 permissions.

### 17.2 Error handling matrix

| Error | Where it is caught | Result |
|---|---|---|
| Check exception | `engine` | `CheckResult(error)`, the other checks continue (FR-20, AC-08) |
| Analyzer error | `models_provider` | Dependent checks `skipped:parse_failed`, a GEN-012 finding |
| Extractor exception | `walker` | `parse_errors` for the extractor and no `LimitEvent`; sibling extractors continue; GEN-012 |
| `BudgetExceeded` | engine / walker | `skipped:limit_reached` or `timeout`, `LimitEvent`, `analysis_incomplete` |
| Worker `MemoryError` / segfault / kill | supervisor | Resume (§12.4); if that fails, the remaining pairs get synthetic `skipped`, `analysis_incomplete` |
| IPC schema/size violation | supervisor | The worker is killed (treated as compromised), `analysis_incomplete`, WARNING log |
| Root cannot be opened / integrity error | intake / orchestrator | The target is listed in the report, exit 3 |
| Config error | config.loader | `ConfigError` → exit 2, the key name is written, its value is not |
| AI errors | scoring.service | `AIScoreResult.status`, fallback; the exit code does not change (FR-35) |
| Counting invariant violation | stats | `CountingInvariantError` → the report is written with a warning, exit 1 |
| Report write error | writer | ERROR log, exit 3 |

Exception texts are written to the report as `type(e).__name__ + ": " + for_log(str(e))`. Tracebacks go only into the `-vv` log and pass through the redaction filter.

---

## 18. Test Strategy

### 18.1 Layers

| Layer | Directory | Content | Owner |
|---|---|---|---|
| Contract | `tests/unit/core` | Spec validation, serde strictness (unknown key, enum, type), invariant, `Evidence` truncation, `CheckOutcome` rules. Existing: `test_contracts.py` (7 tests). | WP-1 |
| Unit | `tests/unit/*` | safety (bounded_io, names, text, regexes), walker, the engine status table (every row), aggregate (merging/suppression/IDs), deterministic score (the 10 scenarios in AC-12), policy, redact, validate, reporters | Module owner |
| Check | `tests/checks/<fam>/` | Per check, **model-level** (fast, dependency-free) and **byte-level** (fixture + manifest) tests; positive, negative and threshold boundary | WP-3/WP-4 |
| Correlation | `tests/correlation/` | For every CMB, the full combination and a "one condition missing" negative | WP-4 |
| Integration | `tests/integration/` | End-to-end `malscope scan` (**not** a subprocess, a `cli.main([...])` call), AC-01..AC-11/16/25/28, determinism (two runs), invariant (all fixtures), offline socket test, resume (poisoned artifact via a test hook) | WP-1 + WP-5 |
| Security | `tests/security/` | SEC §5: ST-01..ST-70. The `assert_security_invariants` fixture (no files created, exit code, RSS ceiling, schema, absence of ESC and canaries) | Everyone (ownership §20) |
| Property / fuzz | `tests/property/` | hypothesis: sanitizer properties, defang idempotency, typedetect/extractor/analyzer not crashing, monotonicity and order independence of the deterministic score | WP-2/WP-5 |
| Live | `tests/live/` (`-m live`) | Injection corpus (PI-01..15) and refusal rate with the real API; nightly job only | WP-5 |

### 18.2 Fixture builders

- Under `tests/fixtures/builders/` there are stdlib-only builders: `make_min_pe`, `make_min_dotnet`, `make_min_elf`, `make_ole` (a small CFB writer), `make_ooxml` (vbaProject with MS-OVBA RLE), `make_lnk`, `make_pdf`, `make_rtf`, `make_zip` (flag and attr controlled, bomb/traversal/overlap), `make_iso` and `make_text` (CAT §11.2).
- `build_fixtures.py` is deterministic (seed = 42, fixed mtime) and generates the fixtures in CI. **Binary fixtures are not committed to the repository.** EICAR fixtures are in a separate directory.
- Fixtures are harmless: targets are `.invalid` / `.example` / RFC 5737 IPs, the payload is EICAR or `MALSCOPE-TEST-PAYLOAD`, and the `.text` content is `C3` (CAT §11.1).
- Bomb fixtures are never unpacked to disk; only their compressed form is produced piece by piece.
- `manifest.toml` contains, for every fixture, the expected status and severity of the targeted checks, plus the assertion "no other check should produce high/critical".

### 18.3 CI gates

| Gate | Criterion |
|---|---|
| Matrix | Python 3.11 / 3.12 / 3.13 × {**minimal** (stdlib only), **full** (all extras)} |
| Coverage | Overall ≥ 85%; core (`core`, `pipeline/stats`, `pipeline/engine`, `pipeline/aggregate`, `scoring/deterministic`, `scoring/policy`, `scoring/redact`, `safety/limits`) ≥ 95% |
| Catalog contract | `tools/catalog_sync.py`: registry ↔ `02_CHECK_CATALOG.md` (ID, severity, priority, CL ref); 194 checks in the MVP; every check has a positive and a negative test |
| Static | `black --check`, `ruff check`, `mypy --strict`, `lint-imports`, `bandit -r src`, `tools/seclint.py`, `pip-audit`, `gitleaks` |
| Security | ST tests green (long fuzzing in the nightly job) |
| Performance | NFR-08 benchmark (nightly, reference machine) |

---

## 19. Code Standards and Forbidden-API Enforcement

### 19.1 Format and style

| Topic | Rule |
|---|---|
| Formatting | **black**, line length 100, target py311. `ruff format` is not used (a single formatter). |
| Lint | **ruff**: `E,F,W,I,B,C90,UP,S,TID,D,N,SIM,RUF,PTH,ANN`; mccabe ≤ 10; pydocstyle `google` |
| Types | **mypy --strict** for all of `src/` (mandatory in the core, NFR-14). Optional libraries with `ignore_missing_imports`; library objects stay inside the analyzer. |
| Docstrings | Google style, **English**. Mandatory for public classes and functions. `Args:`, `Returns:`, `Raises:`. The first line of a check module has the form `"""<ID>: <title> (catalog x.y)."""`. |
| Language | Code, docstrings, log messages, finding texts, enum values, CLI/report output and all documentation (`docs/user`, `docs/dev`, `docs/design`) are in English (ADR-11). Detection patterns may contain other languages. |
| Models | `@dataclass(frozen=True, slots=True)`; `field(default_factory=...)` instead of mutable defaults; `bytes` fields only in worker-internal types |
| Imports | Absolute imports; `from __future__ import annotations`; circular imports forbidden (import-linter) |
| Errors | Broad `except Exception` only in boundary layers (engine, walker, supervisor, service) and always converted into a result; `assert` is not used for security checks (S101) |
| Naming | Check functions `<fam>_<short_name>`; pattern IDs `UPPER_SNAKE_NN` |

### 19.2 Forbidden APIs (SEC §3.2) and enforcement

| Mechanism | Scope |
|---|---|
| ruff `TID251` banned-api (`pyproject.toml`) | `pickle`, `marshal`, `shelve`, `subprocess`, `os.system/popen/startfile/exec*/spawn*/posix_spawn`, `pty`, `webbrowser`, `tempfile.mktemp`, `tarfile...extract(all)`, `zipfile...extract(all)`, `zipfile.Path`, `shutil.unpack_archive`, `xml.etree/dom/sax/parsers.expat`, `yaml`, `runpy`, `zipimport`, `py_compile`, `compileall`, `zlib/gzip/bz2/lzma.decompress`, `ast.literal_eval`, `ctypes`, `signal.alarm`, `requests`, `httpx`, `urllib.request`, `http.client`, `socket` |
| ruff `S` (bandit) | `eval`/`exec` (S307/S102), `yaml.load` (S506), XML (S313-S320), `verify=False` (S501), `random` in a security context (S311), MD5/SHA1 for security purposes (S324), `assert` (S101) |
| Permitted exceptions | Only via `per-file-ignores`: `worker/netguard.py` (`socket`), `safety/bounded_io.py` (decompressobj; not `*.decompress`), `safety/xml.py` (`xml.etree` for the ADR-15 fallback), `scoring/providers/anthropic.py` (network). Every exception line carries `# noqa: TID251  # SEC-ALLOW: <ADR/issue>` and is listed in `docs/security/allowlist.md`. |
| `tools/seclint.py` (AST) | What ruff cannot see: use of `Connection.send/recv`, `Queue.put/get`; `log.*(<f-string or sample variable>)`; `print(f"...")` outside reporters; `ZipFile.read(`; argument-less `.read()` (on a sample object); `w/a/r+` mode for `open(...)` (sample path); use of `re.compile` outside `safety/regexes.py`; the exec bit via `os.chmod`; use of `importlib.import_module` outside `core/registry.py` |
| import-linter | `core` → no upper layer; `checks`/`correlation` → only `core` + `safety`; orchestrator packages → no `analyzers`/`extractors`/`checks`; network libraries only in `scoring.providers` |
| Bandit (second opinion) | `bandit -r src -ll` |
| Pre-commit | black, ruff, mypy (changed files), seclint, gitleaks |

---

## 20. Development Work Packages

### 20.1 Overall plan and milestones

```
Week:         1        2        3        4        5        6        7        8
WP-1  [M1 contracts✔][engine/walker/worker/aggregate]──[resume, stats, e2e]──[stabilisation]
WP-2      [typedetect, text, bounded_io, fs, names][pe/ole/ooxml/pdf/rtf/lnk/archive/html + extractors]
WP-3      [GEN/STR (with model tests)][PE/NET/ELF]─────────────[fixture/byte tests]
WP-4      [SCR/LNK/ARC][OFF/RTF/PDF/HTM/WIN]──────[CMB-001..010][fixture/byte tests]
WP-5      [deterministic+policy][redact/summary/injection/validate][providers][reporters][CLI]
M1 (end of w1): core interfaces FROZEN (this delivery) · M2 (w3): end-to-end single file (10 Phase-0 checks)
M3 (w6): 194 checks + AI · M4 (w8): AC-01..29 green, security review (RV)
```

To reduce dependencies between packages:

1. **Contracts are fixed in WP-1** (`core/*`, `analyzers/base.py`, `extractors/base.py`, `worker/protocol.py`, `scoring/api.py`, `scoring/providers/base.py`, `reporting/base.py`, `config/schema.py`, `safety/limits.py`, `safety/text.py`).
2. **WP-3/WP-4 do not wait for WP-2:** Checks are tested by building the `core/parsed.py` models by hand (`malscope.testing.make_check_context`). Byte-level tests are added as the WP-2 analyzers arrive.
3. **WP-5 does not wait for WP-1:** Scoring works with a `ScoringInput` and reporting with a `Report` object; both can be built by hand (`tests/unit/scoring/factories.py`).
4. **WP-2 does not wait for the WP-1 walker:** Analyzers and extractors are tested independently with `AnalyzerInput` / `ExtractInput`.

### 20.2 WP-1: Core models, registry, pipeline, worker

| Field | Content |
|---|---|
| **Owned files** | `core/*` ●, `config/schema.py` ●, `config/loader.py`, `config/defaults.toml`, `safety/limits.py` ●, `safety/text.py` ●, `safety/regexes.py`, `worker/protocol.py` ●, `worker/process.py`, `worker/netguard.py`, `worker/supervisor.py`, `pipeline/*` (`stats.py` ●), `logs.py`, `testing.py` ●, `analyzers/base.py` ●, `extractors/base.py` ●, `scoring/api.py` ●, `scoring/providers/base.py` ●, `reporting/base.py` ●, `tools/new_check.py`, `tools/catalog_sync.py`, `tools/seclint.py`, `tools/gen_schema.py`, `pyproject.toml` ●, CI workflows, `docs/dev/writing-a-check.md`, `docs/adr/*` |
| **Interfaces provided** | `@check`, `CheckSpec`/`CheckMeta`/`CheckOutcome`, `CheckContext`/`CorrelationContext`, all `core.models` and `core.parsed` types, `ModelKey`, `ByteView`, `Budget`/`Limits`, `PatternSource` (`safety.regexes.PatternRegistry`: `register(id, pattern, *, flags, max_match)`, `search_text`, `keywords`), the `ANALYZERS`/`EXTRACTORS`/`REPORTERS` registries, `Scorer`/`ScoringInput`, `serde`, `make_check_context` |
| **Interfaces consumed** | WP-2: `ANALYZERS`, `EXTRACTORS`, the `TypeDetector` implementation (`analyzers.typedetect.detect`). WP-5: the `Scorer` implementation, reporters. |
| **Definition of done** | (1) Contract files are clean under `mypy --strict` and ruff (**M1: met in this delivery**). (2) `malscope scan` analyses a fixture in the worker; produces an end-to-end `Report` with a stub analyzer and the 10 Phase-0 checks (M2). (3) Every row of the engine status table is tested. (4) AC-05, 06, 08, 11, 16, 19, 24 green. (5) Resume: the poisoned-artifact scenario via a test hook is green and the invariant holds. (6) ST-29, 35, 41, 50, 53, 56, 57, 68 green. (7) Core coverage ≥ 95%. (8) `docs/dev/writing-a-check.md` and `tools/new_check.py` ready. |

### 20.3 WP-2: Parsers (analyzers) and extractors

| Field | Content |
|---|---|
| **Owned files** | `analyzers/typedetect/*`, `analyzers/{text,script,pe,dotnet,elf,ole,ooxml,rtf,pdf,lnk,archive,html}.py`, `extractors/*` (except base), `safety/{bounded_io,fs,names,xml}.py`, `tests/unit/{analyzers,extractors,safety}`, `tests/fixtures/builders/*`, `tests/fixtures/build_fixtures.py`, `tests/property/test_parsers_*.py`, `docs/dev/writing-a-parser.md` |
| **Interfaces provided** | A registered `AnalyzerSpec` for every model in `core/parsed.py`; the extractors in §9.2 (`ExtractorSpec`); `detect(data, display_name, type_hint, budget) -> TypeInfo`; `inflate_bounded`, `write_child`, `analyze_entry_name -> NameFlags`, `safe_xml_fromstring`; fixture builders (used by WP-3/WP-4) |
| **Contract rules** | Adding model fields is free (backward compatible). Renaming or removing requires an RFC. Errors leave only as `ParseFailed` / `DependencyMissing` / `EncryptedContent` / `BudgetExceeded`. |
| **Definition of done** | (1) AC-02, 03, 04, 17, 18, 19, 20 green. (2) ST-01..17, 18..27 (parser/extractor part) green. (3) For every analyzer and extractor, corrupt/truncated/limit tests and hypothesis fuzzing (CI short, nightly 10,000+). (4) In the minimal (stdlib-only) matrix the `text`, `script`, `rtf`, `pdf`, `html`, `archive` (zip/tar/gzip/iso) and `lnk` (stdlib) models are produced; without `pe` and `ole` libraries, `DependencyMissing` is raised correctly. (5) A fixture for every signature in CL §3.3.1 and §3.3.2. (6) Contribution to the NFR-08 parse time targets measured. |

### 20.4 WP-3: Checks, group A (GEN, STR, PE, NET, ELF) = 96 MVP checks

| Field | Content |
|---|---|
| **Owned files** | `checks/gen/*` (22), `checks/str/*` (26), `checks/pe/*` (34; PE-005 reference ●), `checks/net/*` (7), `checks/elf/*` (7); the family `_patterns.py` files; `tests/checks/{gen,str,pe,net,elf}/*`; manifest entries |
| **Interfaces consumed** | The `core` public API, models (`TEXT`, `PE`, `DOTNET`, `ELF`, `ARCHIVE`), `ctx.features`, `ctx.children`, `ctx.patterns`, `ScanSettings`. **No import dependency on other WP code.** |
| **Special notes** | GEN-020 (YARA): `requires=("yara-python",)`; rules are compiled once in the worker with `yara.compile(filepaths, includes=False)` (module-level `functools.cache`, safe because there is a new worker per root); `metrics={"yara_rules_evaluated": n}` (SEC-82, AC-07). GEN-021/022 use the `ctx.features.type_pack_available` and `ctx.features.limit_events` fields. STR-007's patterns use the `safety.regexes` IDs shared with `scoring/injection.py`. |
| **Definition of done** | (1) Each of the 96 checks is registered and matches the catalog exactly (`catalog_sync` green). (2) For every check, model-level positive and negative tests, and boundary tests for threshold checks. (3) At least one byte-level fixture per check (manifest). (4) Regexes are in the registry and pass the ReDoS test (ST-30). (5) In the minimal matrix PE/NET checks are `skipped:missing_dependency` (AC-09). (6) AC-02, 07 green. |

### 20.5 WP-4: Checks, group B (OFF, RTF, PDF, LNK, SCR, ARC, HTM, WIN) + CMB = 98 MVP checks

| Field | Content |
|---|---|
| **Owned files** | `checks/off/*` (18), `checks/rtf/*` (4), `checks/pdf/*` (11), `checks/lnk/*` (8), `checks/scr/*` (23), `checks/arc/*` (11), `checks/htm/*` (9), `checks/win/*` (4), `correlation/cmb_*.py` (10) and their tests |
| **Interfaces consumed** | The `core` public API, models (`OLE`, `OOXML`, `RTF`, `PDF`, `LNK`, `SCRIPT`, `ARCHIVE`, `HTML`, `TEXT`), `CorrelationContext` (`active`, `subtree`, `cite`) |
| **Special notes** | VBA checks work on `vba_source`; at document level they return `passed` (CAT §8.7 note). `suppresses` relationships (OFF-003 → STR-011, LNK-004 → STR-010, HTM-002 → GEN-017/SCR-010 etc.) are written into the spec; suppression is applied by aggregate (WP-1). CMBs do not see bytes and work only with `ProvisionalFinding`s. |
| **Definition of done** | (1) 98 checks registered and matching the catalog exactly. (2) Model-level positive and negative tests; "one condition missing" negatives for CMBs. (3) Byte-level fixtures (WP-2 builders for OFF, LNK, PDF, ARC, HTM). (4) AC-04 (finding side), AC-18 (ARC-001) green. (5) The CAT §9.4 example chain produces the expected findings and dedup groups end to end. |

### 20.6 WP-5: Scoring, AI, reporting, CLI

| Field | Content |
|---|---|
| **Owned files** | `scoring/*` (except `api.py` and `providers/base.py`; these are the WP-1 contract), `scoring/weights.toml`, `pricing.toml`, `prompts/*`, the `[ai]`/`[redaction]`/`[scoring]` validation helpers in `config`, `safety/{defang,render,secrets}.py`, `reporting/*` (except `base.py`), `cli/*`, `docs/user/*`, `docs/schema/finding_summary.schema.json`, `tests/unit/{scoring,reporting,cli}`, `tests/live/*`, ST-40..46, ST-60..67 |
| **Interfaces provided** | `ScoringService` (the `Scorer` protocol), `console`/`json`/`md`/`html` in `REPORTERS`, `cli.main(argv) -> int`, `for_terminal`/`for_html`/`for_markdown`/`for_csv`, `defang`/`refang`, `SecretValue` and the redaction filter (used by WP-1's `logs.py`) |
| **Interfaces consumed** | `ScoringInput`, `Report`, `Finding`, `ScanStats`, `CheckMeta` (metadata for the report), `MalscopeConfig` |
| **Definition of done** | (1) AC-12, 13, 14, 15, 21, 25, 27, 28 green. (2) PI-01..PI-15 green with the mock; live job defined. (3) `AnthropicProvider` request body test: no `temperature`/`top_p`/`top_k`/prefill/`tool_choice`; `output_config.format` present. (4) Every row of the ADR-04 decision table tested (no key, `allow_anthropic_env_key`, `--ai`, `--no-ai`, `--offline`). (5) ADR-06 policy cases (§13.6) tested. (6) JSON schema generated, snapshot test present; determinism test (AC-11) green. (7) HTML/MD/console injection tests (ST-40..46) green. (8) User documentation complete. |

### 20.7 Interface change process (RFC)

- `core/`, `worker/protocol.py`, `*/base.py`, `scoring/api.py` and `config/schema.py` are **frozen contracts** (M1). A change requires a short RFC under `docs/adr/`. The WP-1 owner and the affected WP owners approve it.
- **Backward-compatible changes** (adding an optional field, a new enum value, a new `ModelKey`) take the fast path with a single approval.
- **Breaking changes** (removing or renaming a field, changing a type) require a `PROTOCOL_VERSION` or `schema_version` bump.
- CODEOWNERS: `src/malscope/core/` → WP-1; `analyzers/`, `extractors/` → WP-2; `checks/{gen,str,pe,net,elf}` → WP-3; `checks/{off,rtf,pdf,lnk,scr,arc,htm,win}`, `correlation/` → WP-4; `scoring/`, `reporting/`, `cli/` → WP-5.

### 20.8 Dependency matrix between packages

| ↓ needs / provides → | WP-1 | WP-2 | WP-3 | WP-4 | WP-5 |
|---|---|---|---|---|---|
| **WP-1** | — | Analyzer/extractor implementations (a stub is enough for M2) | Phase-0 checks (M2) | — | Scorer + JSON reporter (a stub is enough for M2) |
| **WP-2** | Contracts (ready ●) | — | — | — | — |
| **WP-3** | Contracts + `testing` (ready ●), `safety.regexes` | Builders (only for byte tests) | — | — | — |
| **WP-4** | Contracts (ready ●), aggregate (for suppression tests) | Builders (byte tests) | — | — | — |
| **WP-5** | Contracts (ready ●) | — | STR-007 pattern IDs (shared) | — | — |

---

## 21. Interface Code Delivered by WP-1

The following files were written and verified together with this document.

| File | Content |
|---|---|
| `pyproject.toml` | hatchling build; `dependencies = []`; extras (`pe`, `office`, `dotnet`, `lnk`, `yara`, `ai`, `xml`, `full`, `dev`); black/ruff (banned-api)/mypy strict/pytest/coverage/import-linter configuration |
| `src/malscope/__init__.py`, `__main__.py` | Version, catalog version, `python -I -m malscope` |
| `core/enums.py` | All enums (§6.1) |
| `core/errors.py` | The `MalscopeError` hierarchy (`BudgetExceeded`, `SkipCheck`, `ParseFailed`, `DependencyMissing`, `EncryptedContent`, `SerdeError`, `ConfigError`…) |
| `core/ids.py` | ADR-01 regexes, `finding_id`/`artifact_id`/`node_id` |
| `core/filetypes.py` | `FileType`, `GROUPS`, `EXEC_TYPES`, `TYPE_PACK_FAMILIES`, `resolve_applies_to` |
| `core/models.py` | All models in §6.3–§6.8 |
| `core/parsed.py` | Analyzer output models (`TextView`, `ScriptModel`, `PeModel`, `DotnetModel`, `ElfModel`, `OleModel`, `OoxmlModel`, `RtfModel`, `PdfModel`, `LnkModel`, `ArchiveListing`, `HtmlModel`) |
| `core/modelkeys.py` | Typed model keys |
| `core/context.py` | `ByteView`, `ModelProvider`, `PatternSource`, `ScanSettings`, `ArtifactFeatures`, `CheckContext`, `ProvisionalFinding`, `CorrelationContext` |
| `core/check.py` | `CheckSpec` (validated), `CheckMeta`, `CheckOutcome`, `RegisteredCheck`, `@check` |
| `core/registry.py` | `CheckRegistry`, `NamedRegistry`, `discover_checks` (allowlisted entry points) |
| `core/serde.py` | Strict JSON ↔ dataclass (pickle-free IPC) |
| `core/deps.py` | Optional package probing (`find_spec`) |
| `config/schema.py` | `MalscopeConfig`, `AIConfig` (`enabled = True`, `allow_anthropic_env_key = False`), `assert_no_secrets`, `resolve_api_key` |
| `safety/limits.py` | `Limits` (NFR-03 + SEC-10 + ADR-07), `Budget` |
| `safety/text.py` | `escape_invisible`, `display_name`, `raw_name_b64`, `for_log` |
| `worker/protocol.py` | `WorkerJob` (including resume fields), `WorkerEvent`, `ArtifactDiscovered`, `ArtifactDone`, `DraftRecord`, `EventType` |
| `pipeline/stats.py` | `compute_scan_stats` (invariant-enforcing), `compute_finding_stats` |
| `analyzers/base.py`, `extractors/base.py` | Analyzer, TypeDetector and extractor contracts and their registries |
| `scoring/api.py`, `scoring/providers/base.py` | `ScoringInput`/`Scorer`; `ScoringProvider`, `ProviderRequest` (no sampling parameters), error hierarchy |
| `reporting/base.py` | `Reporter`, `REPORTERS` |
| `cli/__init__.py` | `main()` placeholder (filled in by WP-5) |
| `testing.py` | `make_check_context`, `make_artifact`, `DictModelProvider`, `NullPatternSource` |
| `checks/pe/pe_005_rwx_section.py` | Reference check (§7.6) |
| `correlation/__init__.py` | CMB package |
| `tests/unit/core/test_contracts.py` | 7 contract tests |

**Verification (2026-10-30, Python 3.13):**

```
$ python -c "import malscope, malscope.core, malscope.core.models, malscope.core.registry, ..."
registered: ['PE-005'] 0.1.0.dev0
$ black --check src tests      → clean
$ ruff check src tests         → All checks passed!
$ mypy  (strict, 40 files)     → Success: no issues found
$ pytest tests                 → 7 passed
```

---

## 22. Open Issues

| # | Topic | Proposal | Decision owner |
|---|---|---|---|
| A-1 | Updating the PRD | FR-16 (ID format), FR-18/CAT (`missing_dependency`), FR-28 (dedup key), FR-32 (`moderate`), FR-36 (temperature), FR-44/45 (TOML), NFR-17 (stdlib core), R-01 (isolation in the MVP), FR-43 (exit 1) | PM |
| A-2 | CAT §9.2 multipliers and §7 limits | The catalog should be updated in line with ADR-17 and ADR-08 | Malware analyst |
| A-3 | ADR-15 (DTD-less stdlib XML when defusedxml is missing) | `SEC-ALLOW` approval by the security team; alternatively make `defusedxml` a core dependency (pure Python, small) | AppSec + lead |
| A-4 | Scope of the `pe` analyzer's stdlib fallback | In the MVP only header/sections; without `pefile`, PE checks are `missing_dependency`. A stdlib import table reader is evaluated in Phase 2. | WP-2 + analyst |
| A-5 | 7z (`py7zr`) and RAR (`rarfile`) | Not in the ADR-10 list. Not supported as an optional extra in the MVP; 7z and RAR are handled only via stdlib header listing (ARC checks), and their content is reported as a `skipped:missing_dependency` coverage gap. Adding them requires an ADR. | Lead |
| A-6 | ADR-21 (the AI's `injection_observed` statement triggering the floor) | Recommended; carries no risk because it only moves the score up | AI engineer |
| A-7 | TLP:RED gate (SEC-60) | In the MVP a `--tlp red` flag → `ai_status = disabled`, `reason = tlp_red`. Added to the decision table as row 1.5. | PM + AppSec |
| A-8 | Two-stage mode (`malscope score report.json`, SEC-06) | Phase 2; the architecture is ready because a `ScoringInput` can be built from the report | PM |

*This is a living document. Contract changes go through the §20.7 RFC process, and this document and `src/malscope/core/` are updated in the same PR.*
