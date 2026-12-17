# malscope: Code Review (Staff Engineer)

| | |
|---|---|
| Scope | `src/malscope` (359 modules, ~41.4k lines), `tests` (79 files, ~14.2k lines), `tools/`, `pyproject.toml`, `docs/user`, `docs/dev` |
| Reference | `docs/design/05_ARCHITECTURE.md`, `docs/dev/TEAM_RULES.md` |
| Method | Code was **not changed**. The gates were run (ruff, black, mypy, pytest, seclint, catalog_sync). import-linter could not be installed, so the contracts were checked directly + transitively with the AST. Metrics were measured with AST scripts. The CLI and config documentation were compared by actually running them. |
| Date | 2026-11-02 |

## 0. Summary

The **skeleton of the code base is strong**. ruff (all rules), black and `mypy --strict` are clean; **100%** of the 359 modules, 782 public functions and 232 public classes have docstrings. 194 of 194 checks are in sync with the catalog. All four import-linter contracts (including transitive imports) are **violation-free**. The ID, what/why, severity and FP fields are present in the check docstrings in 194/194 modules.

The real problem is **the "twin infrastructures" left by 5 parallel developers**:

- **There are three separate regex mechanisms.** **0** patterns are registered in the official `safety.regexes.PATTERNS` registry. 223 `re.compile` calls live outside it.
- **There are two separate check helper libraries** (`gen/_base` and `scr/_common`). They handle evidence with different semantics (dedup, ordering, truncation).
- **The same constant tables exist in 3 copies.** `EXEC_EXT`, `DOC_EXT` and the LOLBin lists are examples.
- **Byte decoding and magic detection are rewritten in 4 places.** Some of these are in the check layer; ADR-14 ("checks do not parse") is breached at this point.

In addition:

- There is no root `README.md`, while `pyproject.toml` points to that file as its `readme`. So **the package cannot be built**.
- Most config keys (`[limits]`, `[checks]`, ...) are not described in the user documentation.
- There is a gap in ReDoS test coverage. The existing ReDoS test is also **flaky** (red in 1 of 3 runs).

| Gate | Result |
|---|---|
| `ruff check src tests tools` | clean |
| `black --check` | 441 files clean |
| `mypy` (strict, 359 files) | 0 errors |
| `pytest` | 1098 passed, **1 failed**: `test_wp3_redos[IOC_LEGIT_ABUSE_01]` 1.07 s, threshold 1.0 s. Passed on re-run, i.e. flaky (CR-03). |
| `tools/seclint.py src` | 0 errors, **223 warnings** (all SL012 `re.compile`) |
| `tools/catalog_sync.py` | 194/194, missing/extra/mismatch 0 |
| import-linter contracts (via AST, including transitive imports) | 4/4 violation-free |

Severity distribution: **9 major**, **14 minor**, **4 nit**.

---

## 1. Architectural conformance

### 1.1 Contract and layer measurement

The contracts are defined in `pyproject.toml [tool.importlinter]`. The analysis script built a graph separating each module's top-level, in-function (lazy) and `TYPE_CHECKING` imports. Because import-linter's default is `allow_indirect_imports = False`, transitive paths were also searched with BFS.

| Contract | Direct | Transitive |
|---|---|---|
| core depends on nothing above it | 0 | 0 |
| checks only use core + safety | 0 | 0 |
| orchestrator never imports sample-touching code (RV-01) | 0 | 0 |
| network libraries only in scoring.providers | 0 | 0 |

Highlights from the cross-layer import matrix (top-level and lazy):

- `checks → core` 856 imports, `checks → safety` 2 imports. Checks do not import `analyzers` or `extractors`. ✔
- `scoring → config` 4 imports (`service.py:28`, `decide.py:22`, `redact.py:32`, `summary.py:30`). This contradicts the "scoring ─► core" drawing in §3.2 but is acceptable; it should be added to the document.
- There is a lazy `scoring ↔ reporting` cycle: `scoring/service.py:297` → `reporting.writer`, `reporting/schema.py:97` → `scoring.summary`.
- `analyzers → malscope.testing` (lazy, `analyzers/builtin.py:67`). Production code depends on a test helper (CR-11).
- `extractors → analyzers` 9 imports. The contract does not forbid it, and it is not in the document either.

### 1.2 Do checks parse?

Partly, yes. Details in CR-06.

### 1.3 Circular imports

At module level (top-level imports only, Tarjan SCC) there are two cycles:

- `malscope.core` (`__init__`) ↔ `core.check` / `core.context` / `core.modelkeys`
- `malscope.reporting` (`__init__`) ↔ `reporting.console` / `html` / `markdown`

At package level there are three cycles:

- `pipeline ↔ worker`
- `core ↔ safety`
- `scoring ↔ reporting` (lazy)

Details in CR-12.

---

## 2. Findings (CR list)

Format: **CR-xx: title**, then category, severity and location; then the finding and the recommendation.

### CR-01: No root README; package build/`pip install -e .` fails
- **Category:** Packaging / Documentation. **Severity: major.**
- **Location:** `pyproject.toml:9` (`readme = "README.md"`); there is no `README.md` in the root directory.
- **Finding:**
  - hatchling fails while producing metadata if the `readme` file cannot be found. There was no hatchling/PyPI in this environment, so a build could not be tried; the behaviour is inferred from hatchling's known validation.
  - As a result the `malscope` console command (`[project.scripts]`) can never be installed.
  - `python -m malscope` works only with `PYTHONPATH=src`. Verified: without PYTHONPATH, "No module named malscope".
  - `docs/user/installation.md` contains two misleading directions:
    - It suggests `pip install malscope`; the package is not on PyPI.
    - It suggests `python -I -m malscope`; because `-I` ignores `PYTHONPATH`, it **does not work** in a source checkout (verified).
  - Installing from source or a developer installation is described nowhere.
- **Recommendation:**
  - Add a root `README.md`: a one-paragraph description, a security note (the sample is never executed), installation (`pip install -e ".[dev]"`), 3 example commands, links to `docs/user` and `docs/dev`.
  - Add an "Installing from source" section to `installation.md`. Document the `PYTHONPATH=src python -m malscope` alternative without `-I`.

### CR-02: The official regex registry (`safety.regexes.PATTERNS`) is empty; there are three parallel regex mechanisms
- **Category:** Architecture / Duplication / Security (SEC-16). **Severity: major.**
- **Location:**
  - `src/malscope/safety/regexes.py` → `PATTERNS.ids()` = **0**
  - `src/malscope/checks/gen/_regex.py:1-6, 99-117`: a second registry `REGISTRY`, 180 patterns. The "Until it lands" phrase in the docstring is stale; the registry already exists.
  - `checks/scr/_patterns.py:18`, `checks/htm/_patterns.py:11`, `checks/off/_patterns.py:12`: a third mechanism, the identical `_compile(flags, **patterns)` helper in 3 copies.
  - Plain `re.compile` in pdf, win, lnk, arc and other modules.
  - seclint SL012: 223 warnings. Distribution: `scr/_patterns.py` 55, `htm` 27, `off` 21, `pdf` 19, `win` 15, `analyzers/typedetect/script_lang.py` 13, ...
- **Finding:**
  - The `ctx.patterns.search_text()` and `ctx.patterns.keywords()` API is set up in the worker and passed to checks, but **no check uses it**.
  - `register_keywords` is never called.
  - `docs/dev/writing-a-check.md:101-128, 276` teaches developers exactly this unused API (CR-24).
  - Protections such as windowing, match limits, `max_len` and prefilters are applied differently per family.
  - The naming of `Evidence.pattern_id` is inconsistent too (CR-19).
- **Recommendation:** make `safety.regexes.PATTERNS` the single source. The migration is mechanical:
  1. The `gen/_regex.register(...)` signature is already `(id, pattern, flags, max_len)`. Turn it into a thin wrapper over `PATTERNS.register`, then remove it.
  2. Convert the `_compile(**patterns)` dicts in `scr/htm/off` into `PATTERNS.register` calls.
  3. Once the migration is done, raise seclint SL012 to **error** level.

### CR-03: Gap in ReDoS test coverage; the existing test is flaky; the ST-30 test runs on an empty set
- **Category:** Test / Security. **Severity: major.**
- **Location:**
  - `tests/unit/pipeline/test_regexes.py:88-91` (`test_st30_every_registered_pattern_in_process`)
  - `tests/checks/gen/test_wp3_redos.py:17-45`
  - `tests/checks/scr/test_scr_checks.py:332-344`
- **Finding:**
  - **The ST-30 test runs for nothing:** because `PATTERNS.ids()` is empty, the loop never executes and the test always passes (linked to CR-02).
  - **The WP-3 test** covers only the 180 patterns in `gen._regex.REGISTRY` (gen/str/pe/elf/net).
  - **The WP-4 side** is unprotected. There is no per-pattern ReDoS test for the 223 IDs in the scr/htm/off `_patterns` or for the pdf/win/lnk/arc patterns. The only protection is a test that measures 4 SCR checks together with a single input against a <10 s threshold.
  - **Flaky test:** `test_wp3_redos[IOC_LEGIT_ABUSE_01]` measured 1.07 s on a 200k-character `/dev/tcp/aaaa…` input and failed; it passed on the second run. The threshold depends on wall-clock time and will break randomly on the CI machine. That is why the "All gates green" commit message is not deterministic.
- **Recommendation:**
  - Once all families move to the single registry (CR-02), the ST-30 test gets real coverage automatically.
  - Test a **scaling ratio** instead of absolute time: `t(2N)/t(N) < 3` indicates linearity. Or make the threshold `probe`-based and CPU-normalised.
  - Add a literal prefilter for the long alternation in `IOC_LEGIT_ABUSE_01` (skip windows that contain no `.` or `/`).

### CR-04: Two parallel "check helper libraries"; different evidence semantics
- **Category:** Duplication / Consistency / Explainability. **Severity: major.**
- **Location:**
  - `src/malscope/checks/gen/_base.py:96-214` (`string_kind`, `ev`, `merge_evidence`, `finish`). Used by the WP-3 families: gen, str (47 imports), pe (47), elf (12), net (7).
  - `src/malscope/checks/scr/_common.py:315-617` (`base_kind`, `match_evidence`, `field_evidence`, `metric_evidence`, `first`, `outcome`). Used by the WP-4 families: off (19), arc (12), pdf (11), htm (10), lnk (9), rtf (4), win (4).
- **Finding:** functions that do the same job produce different results.

  | Topic | `gen/_base.finish` | `scr/_common.outcome` |
  |---|---|---|
  | Evidence dedup | Merges by `(form, normalised value)`, sums `occurrences` | None |
  | Ordering | `raises_severity` first, then offset | Input order |
  | Truncation | `MAX_EVIDENCE_ITEMS` + writes `evidence_total` to the metrics | First N, loses the total |
  | `severity == default` | Passed through as is | Normalised to `None` |
  | Evidence kind | `string_kind`: `artifact.extraction or node.extraction` | `base_kind`: only `artifact.extraction` + `CMDLINE → static-structure` |

  Result: the same kind of observation appears in the report with a different order, count and `kind` depending on which family the check was written in. The "explainable" output principle the user asked for breaks here.

  In addition the `scr` family is in practice used as a "shared library". For example `lnk/lnk_001_lolbin_target.py:16` → `from malscope.checks.scr import _common as cm`. Families depending on each other violates the "per-family `_common`" rule in 05_ARCHITECTURE §7.1-3.
- **Recommendation:**
  - Create a single `malscope/checks/_shared/` package. Because it starts with an underscore, discovery skips it.
    - `evidence.py`: `ev`, `field`, `metric`, `child`, `pattern_match`, `string_kind`
    - `outcome.py`: a single `finish()`. Dedup, ordering and `evidence_total` with `gen` semantics; the `severity == default` normalisation with `scr` semantics.
  - Reduce both libraries to thin wrappers delegating to this package, then remove them.
  - The engine may be the right place: the `merge_evidence` logic could also move into `FindingDraft` validation in `pipeline/engine.py`. Then no check could merge evidence the wrong way.

### CR-05: Copies of constant tables (extensions, LOLBins, container types)
- **Category:** Duplication. **Severity: major.** The copies are identical today but prone to drift.
- **Location and evidence:** the copies were compared with Python; all sets are currently equal.

  | Constant | Copies | Size |
  |---|---|---|
  | `EXEC_EXT` | `safety/names.py:29`, `checks/scr/_common.py:80`, `checks/gen/_magic.py:38` | 44 / 44 / 44 |
  | `DOC_EXT` | `safety/names.py:78`, `checks/scr/_common.py:129`, `checks/gen/_names.py:23` | 21 / 21 / 21 |
  | `HIGH_RISK_EXT` | `safety/names.py:104`, `checks/gen/gen_006_risky_extension.py:25` (`RISKY_EXT`) | 25 / 25 |
  | Container types | `checks/scr/_common.py:211` `CONTAINER_TYPES`, `correlation/_common.py:18` `CONTAINERS` | same expression |
  | Archive extensions | `checks/scr/_common.py:193` `ARCHIVE_EXT`, `checks/str/str_004_legit_service_abuse.py:34` `_ARCHIVE_EXT` | |
  | LOLBin names | `checks/scr/_common.py:155` `LOLBINS` (33 names); plus lists embedded in regexes: `checks/htm/_patterns.py:52-53`, `checks/scr/_patterns.py:125-129, 135` | |
  | LOLBin command regexes | `checks/str/_patterns.py:148-161` `STR_LOLBIN_01..05` ≈ `checks/scr/_patterns.py:108-114` `SCR_LOL_MSHTA/RUNDLL32/REGSVR32/CERTUTIL/BITSADMIN` | 5 pairs, bounds slightly different (`\s{1,8}` vs `\s+`) |
  | Scan window | `checks/gen/_base.py:33` `SCAN_WINDOW = 8 MiB`, `checks/scr/_common.py:75` `MAX_SCAN_CHARS = 8 MiB` | |
  | Text upper bound | `checks/gen/_regex.py:39` `MAX_TEXT_CHARS = 32 MB`, `analyzers/text.py:29` `_MAX_TEXT = 32 MB` | should be in `Limits` |
  | Masking | `checks/off/_common.py:103` `mask_user`, `checks/str/str_021_pdb_path.py:37` `mask_user` (same name, different signature), `htm/_common.py:17` `mask_email`, `str/_common.py:261` `mask_secret` | |
  | Refang | `safety/defang.py:85` `refang`, `checks/str/_common.py:210` `refang` | |
  | External host/IP | `scr/_common.py:432` `host_is_external`, `str/_common.py:244` `is_external_ip`, `str/str_010_unc_webdav.py:42` `is_external_host`, `scr/_common.py:619` `url_host_allowed`, `str/_common.py:221` `is_allowlisted` | |
  | Entropy | `checks/gen/_base.py:36` `entropy`, `analyzers/_common.py:94` `entropy` | |
- **Recommendation:**
  - Make `safety/names.py` the single source of the extension tables. Replace the `scr/_common` and `gen/_magic` copies with `from malscope.safety.names import EXEC_EXT, DOC_EXT`.
  - Create `safety/lolbins.py` for LOLBins (or `PATTERNS.register_keywords("LOLBINS", ...)`). Generate the regexes from that list.
  - Reduce `STR_LOLBIN_*` and `SCR_LOL_*` to a single pattern family. The two separate checks (STR-011, SCR-006) can use the same pattern IDs.
  - Have a single entropy helper under `safety/` or `core/`.
  - Gather the mask/refang/host helpers under `checks/_shared/text.py` (CR-04).

### CR-06: Parsing and decoding in the check layer (ADR-14 violation), 4 separate magic/decoder implementations
- **Category:** Architecture / Security. **Severity: major.**
- **Location:**
  - `checks/gen/_formats.py:14, 39-238`: format-end finders for PNG, JPEG, ZIP EOCD, gzip, 7z. Reads fields with `struct.unpack`; uses `zlib.decompressobj(-15)` for gzip (line 192).
  - `checks/gen/_magic.py:107-160`: parses DOS/PE, ELF, ZIP LFH and Mach-O headers with `struct`.
  - `checks/gen/gen_017_decoded_blob.py:29, 55-80`: its own base64/hex/decimal decoding and `zlib.decompressobj(...).decompress(data, 64 KiB)`.
  - `checks/scr/_common.py:505-569`: `try_b64`, `try_hex`, `b64_utf16`, `_MAGICS` / `magic_class`.
  - Counterparts already exist: `extractors/textual.py:1-30` (`encoded_blobs`), `extractors/decoders.py` (via `safety.bounded_io.b64decode_bounded`), `analyzers/typedetect/`, `extractors/decoders.KNOWN_MAGICS`.
- **Finding:**
  - 05_ARCHITECTURE §7.1-2: "A check ... does not parse (ADR-14)". Even so, GEN-017 decodes **a second time** the blobs the extractor already decoded as children.
  - Using `zlib.decompressobj` bypasses SEC-11's `safety.bounded_io` requirement. It is not caught because ruff TID251 bans only `zlib.decompress`.
  - The magic table is kept in 4 places; adding a new format means changing 4 files.
- **Recommendation:**
  - Move the format-end finders under `analyzers/` (e.g. `analyzers/format_end.py`) or into the existing `extractors/binary.py:111 format_end` function. That function already exists, so there is also a **code copy** here. GEN-008 should read the result from a model field.
  - Make the GEN-017 and SCR decode helpers work via `ctx.children` / `decoded_children`. Decoding should stay only in the extractor.
  - Make `analyzers/typedetect` the single source for magic detection. The coarse class checks need (`pe`/`zip`/...) already arrives via `ChildSummary.real_type`.
  - Add a seclint rule "no `struct`, `zlib` or `base64` import under `checks/`".

### CR-07: Extractors silently swallow parse errors (contradicts §17.2)
- **Category:** Error model / Explainability. **Severity: major.**
- **Location:**
  - `extractors/archives.py:104` (`BadZipFile/OSError/ValueError → return`), `:126` (`→ continue`)
  - `extractors/office.py:101` (`→ return`), `:118` (`→ continue`)
  - `extractors/binary.py:221` (`→ continue`)
  - On the analyzer side: `analyzers/text.py:178` (`→ pass`), `analyzers/pdf.py:210`
  - 68 "silent swallow" points in total (`pass`, `continue` or a constant `return`). Distribution: extractors 25, checks 14, analyzers 11, pipeline 7.
- **Finding:**
  - Per 05_ARCHITECTURE §17.2, an extractor error should be written to the `parse_errors` field and a GEN-012 finding should be produced.
  - Analyzers do this consistently thanks to `pipeline/models_provider.py:135-151`. Extractors, however, return on a corrupt ZIP without producing any children and leave no trace.
  - Result: the report says "analysis complete" while the archive content may never have been inspected.
- **Recommendation:**
  - In extractors, `yield` an `ExtractionIssue` event (similar to `LimitEvent`) instead of swallowing; the walker writes it to `parse_errors`.
  - Alternatively add a `parse_error(detail)` helper to `extractors/_base.py`.
  - At least write a `ctx.log.debug` for every `except ...: continue`.

### CR-08: Most config keys are missing from the user documentation
- **Category:** Documentation. **Severity: major** (the user explicitly asked for "everything documented").
- **Location:** comparison of `docs/user/cli-reference.md` §"Configuration (TOML)" with `src/malscope/config/defaults.toml` and `config/loader.py:309-380`.
- **Finding:**
  - The example TOML in the document was actually loaded and `scan ... -c doc.toml --no-ai` gave exit 0; i.e. what is described is **correct**.
  - What is missing: the following keys appear nowhere in `docs/user` or `docs/dev`.

  | Section | Keys not in the documentation |
  |---|---|
  | `[limits]` | All 31 keys (`max_root_size`, `max_depth`, `root_timeout_s`, `check_timeout_s`, `artifact_timeout_s`, `max_worker_restarts`, ...) |
  | `[checks]` | `enable`, `disable`, `archive_passwords`, `yara_rule_dirs`, `installer_allowlist`, `[checks.params."ID"]`, `[checks.severity]` |
  | `[scoring]` | `weights_file` |
  | `[ai]` | `thinking`, `max_retries`, `prompt_version`, `prompt_cache`, `max_findings_sent`, `max_evidence_chars_per_finding`, `divergence_threshold`, `critical_floor`. The last two are **in no document at all**, including 05_ARCHITECTURE. |
  | `[report]` | `min_severity` |
  | `[targeting]`, `[ioc]`, `[plugins]`, `[paths]` | All |

  The features users need most, such as archive passwords, per-check thresholds (`checks.params`) and severity overrides, cannot be discovered.
- **Recommendation:**
  - Add a configuration document. Its content should be the fully commented `defaults.toml` plus a type, default and effect table for every key.
  - Write a `tools/config_doc_sync.py` that generates this table from the `config/loader.py` schema and tests the difference with the document (similar to `catalog_sync`).

### CR-09: Repository hygiene: `__pycache__` committed, no `.gitignore`/LICENSE/CI, reports written to the repository root
- **Category:** Packaging / Security hygiene. **Severity: major.**
- **Location:** `git ls-files | grep -c __pycache__` = **446**; no `.gitignore` in the root. `pyproject.toml:12` `license = "Apache-2.0"` but no `LICENSE` file. No `.pre-commit-config.yaml` and no CI definition (§18.3 and §19.2 describe them). `config/defaults.toml` `out_dir = "./malscope-reports"`.
- **Finding:**
  - The default report directory is resolved against the CWD. Anyone running inside the repository leaves JSON reports with IOCs and file names derived from samples in the repository root. Right now there are 7+ untracked reports under `malscope-reports/` (from other processes). Without a `.gitignore`, they get committed with `git add -A`.
  - `.pyc` files produce diff noise on every commit.
- **Recommendation:**
  - Add a `.gitignore`: `__pycache__/`, `*.pyc`, `.mypy_cache/`, `.ruff_cache/`, `.pytest_cache/`, `malscope-reports/`, `dist/`.
  - Untrack the `.pyc` files with `git rm -r --cached`.
  - Add a `LICENSE`.
  - Make the default `out_dir` `$XDG_STATE_HOME/malscope/reports` or `~/.local/state/malscope/reports`; or at least warn in the README.
  - Add a `.pre-commit-config.yaml`: black, ruff, mypy, seclint, catalog_sync.

### CR-10: The `version` command lists optional packages not in pyproject
- **Category:** Packaging / Documentation consistency. **Severity: minor.**
- **Location:** `core/deps.py` `OPTIONAL_PACKAGES`; `py7zr`, `pycdlib`, `pyelftools`, `rarfile` appear in the output of `python -m malscope version`. They are not in the extras in `pyproject.toml:27-38`, nor in the extras table of `docs/user/installation.md`.
- **Recommendation:** either add extras (`archive = ["py7zr", "rarfile"]`, `iso = ["pycdlib"]`, `elf = ["pyelftools"]`) and document them in the installation doc, or remove them from the list. Add an equality test between the `full` extra and `OPTIONAL_PACKAGES`.

### CR-11: A test helper and a second ModelProvider in the production package
- **Category:** Architecture / Duplication. **Severity: minor.**
- **Location:**
  - `analyzers/builtin.py:62-117` (`make_artifact_for`, `LocalModelProvider`; `from malscope.testing import make_artifact` on line 67)
  - `extractors/builtin.py:1, 30-50` (`extract_all`, "tests" in its docstring)
  - The production counterpart: `pipeline/models_provider.py:71` `LazyModelProvider`
- **Finding:**
  - Tests run with a different model provider than production. The error and budget mapping (`models_provider.py:135-151`) is not exercised the same way in tests.
  - No contract forbids importing `malscope.testing` from production packages.
- **Recommendation:**
  - Move these helpers under `malscope/testing.py` (or `tests/support`).
  - Use `LazyModelProvider` directly instead of `LocalModelProvider`.
  - Add an import-linter contract: `analyzers`, `extractors`, `checks`, `pipeline`, `worker`, `scoring`, `reporting`, `cli` → `malscope.testing` forbidden.

### CR-12: Circular imports; the "no circular imports" rule is not enforced
- **Category:** Architecture. **Severity: minor.**
- **Location:**
  - `worker/process.py:41-46` → `pipeline.engine/intake/jobconfig/models_provider/outcomes/walker`, while `pipeline/orchestrator` → `worker.supervisor`. Result: `pipeline ↔ worker`.
  - `core/context.py:31` → `safety.limits`, while `safety/limits.py:15-16`, `safety/bounded_io.py:29-30`, `safety/regexes.py:39`, `safety/names.py:15` → `core.*`. Result: `core ↔ safety`.
  - `scoring/service.py:297` ↔ `reporting/schema.py:97` (lazy).
  - `core/__init__` ↔ `core.check/context/modelkeys` (SCC), `reporting/__init__` ↔ `console/html/markdown` (SCC).
- **Finding:** 05_ARCHITECTURE §19.1 says "circular imports forbidden (import-linter)", but pyproject has no `layers` or `independence` contract. It works now thanks to Python's tolerance of partial initialisation; it can break when import order changes.
- **Recommendation:**
  - Move the pipeline parts used by `worker.process` (engine, walker, intake, models_provider, outcomes, jobconfig) into a separate "worker-side pipeline" package such as `malscope.engine`; the orchestrator side stays `pipeline`.
  - Break the `safety.limits` → `core.enums/errors` dependency: move `LimitName` and `BudgetExceeded` into `safety.limits` and re-export them from `core`, or the reverse.
  - Have `scoring` use a shared `safety.fs.write_private_text` instead of `reporting.writer`.
  - Add a `type = "layers"` contract to pyproject: `cli > pipeline > (scoring | reporting | correlation) > worker > (checks | extractors > analyzers) > safety > core`.

### CR-13: Gaps in the import-linter contracts
- **Category:** Architecture. **Severity: minor.**
- **Location:** `pyproject.toml:195-230`.
- **Finding:** there are no violations today, but the following are protected by no contract:
  - the `analyzers` / `extractors` → `checks` / `correlation` / `scoring` / `reporting` / `cli` / `pipeline` direction
  - `checks` → `malscope.testing` / `malscope.logs`
  - `reporting` → `config`
  - the `malscope.testing` → production direction
  - APIs such as `zlib.decompressobj` (CR-06)
- **Recommendation:** the `layers` contract in CR-12 closes most of these gaps. In addition, for environments where the tool cannot be installed, add the AST-based check used in this review (including transitive imports) to CI as `tests/unit/tools/test_import_contracts.py`.

### CR-14: Long and complex functions; unjustified `noqa: C901`
- **Category:** Clean code. **Severity: minor.**
- **Finding:**
  - 28 of 1329 functions exceed 50 lines; 1 exceeds 100 lines.
  - 12 functions are exempted from the mccabe ≤ 10 rule with `# noqa: C901`. 3 of them have no rationale: `worker/supervisor.py:233`, `analyzers/html.py:52`, `core/serde.py:96`.
  - The table below lists the 25 longest functions. The "cc" column is an approximation computed from the number of branches; it comes out slightly higher than the mccabe number.

  | # | Lines | cc≈ | Location | Function |
  |---|---|---|---|---|
  | 1 | 109 | 10 | `scoring/service.py:337` | `ScoringService._call_with_retry` |
  | 2 | 100 | 27 | `scoring/summary.py:249` | `FindingSummaryBuilder.build` |
  | 3 | 99 | 34 | `scoring/policy.py:56` | `apply_policy` (noqa C901) |
  | 4 | 95 | 10 | `pipeline/orchestrator.py:286` | `_scan_target` |
  | 5 | 91 | 8 | `pipeline/walker.py:460` | `Walker._accept_valid` |
  | 6 | 90 | 20 | `reporting/markdown.py:198` | `MarkdownReporter._score` |
  | 7 | 88 | 24 | `scoring/providers/fallback.py:45` | `FallbackProvider.build` |
  | 8 | 86 | 33 | `cli/commands/scan.py:208` | `run_scan` (noqa C901) |
  | 9 | 84 | 19 | `reporting/html.py:223` | `HtmlReporter._score` |
  | 10 | 66 | 22 | `checks/htm/htm_004_credential_form.py:47` | `htm_credential_form` |
  | 11 | 66 | 13 | `pipeline/aggregate.py:468` | `aggregate` |
  | 12 | 64 | 37 | `core/serde.py:96` | `_decode` (noqa C901, unjustified) |
  | 13 | 62 | 23 | `analyzers/elf.py:182` | `analyze_elf` |
  | 14 | 61 | 17 | `checks/pe/pe_024_resource_payload.py:91` | `pe_resource_payload` |
  | 15 | 61 | 4 | `worker/process.py:363` | `run_worker` |
  | 16 | 59 | 11 | `scoring/service.py:130` | `ScoringService.__init__` |
  | 17 | 59 | 11 | `pipeline/stats.py:19` | `compute_scan_stats` |
  | 18 | 59 | 11 | `pipeline/correlate.py:56` | `run_correlation` |
  | 19 | 58 | 15 | `extractors/textual.py:126` | `extract_encoded_blobs` (noqa C901) |
  | 20 | 58 | 12 | `analyzers/pe.py:98` | `parse_headers` |
  | 21 | 58 | 10 | `checks/gen/gen_017_decoded_blob.py:141` | `gen_decoded_blob` |
  | 22 | 57 | 15 | `config/loader.py:443` | `load_config` |
  | 23 | 53 | 19 | `analyzers/dotnet.py:300` | `analyze_dotnet` |
  | 24 | 53 | 17 | `extractors/archives.py:86` | `extract_zip` |
  | 25 | 52 | 14 | `checks/lnk/lnk_005_appended_data.py:47` | `lnk_appended_data` |

  Highest approximate complexity: `serde._decode` 37, `apply_policy` 34, `run_scan` 33, `typedetect/zip_subtype.classify_zip_names` 29, `analyzers/html._Collector.handle_starttag` 27.
- **Recommendation:**
  - `apply_policy`: turn the rule list into a table of `(predicate, action, reason)` tuples. This improves both readability and explainability; every clamp reason becomes a table row.
  - `run_scan`: split into 4 helpers for argument resolution, config loading, scanning and report writing.
  - `serde._decode`: use a per-type dispatch dict (`dataclass`, `tuple`, `Enum`, `Optional`, ...).
  - Write a rationale on the 3 unjustified `noqa: C901` lines.

### CR-15: Duplication in the reporters; building the same table three times and inconsistent truncation
- **Category:** Duplication / Consistency. **Severity: minor.**
- **Location:** `reporting/markdown.py:198-287` `_score`, `reporting/html.py:223-306` `_score`, `reporting/console.py:183` `_score`. Similarly `_tree` (console:115, markdown:103, html:139) and `_findings` (console:149, markdown:113, html:150).
- **Finding:**
  - The same "Category/Raw/Cap/Result" and 9-column contribution tables are built twice, row by row.
  - Markdown truncates cells (`_c(r.finding_id, 12)`, `_c(det.version, 20)`), HTML does not (`_e(...)`). The same report shows different content in the two formats.
  - The truncation lengths (12, 20, 40, 64, 255, 300, 400) are scattered magic numbers.
  - `reporting/view.py` is a good start, but it does not produce the table data.
- **Recommendation:** add `score_tables(report) -> list[Table(headers, rows)]` to `view.py`. Renderers should only apply escaping and formatting. Move the truncation lengths to `Final` constants in `view.py`.

### CR-16: Use of `type: ignore` (17), some due to missing type narrowing
- **Category:** Clean code / Type safety. **Severity: minor.**
- **Location:**
  - `analyzers/pe.py:283, 285, 286, 290, 292, 381`: 6× `[operator]`. `img.off()` returns `int | None`; mypy cannot narrow because the `None` check is buried inside the `range(...)` expression.
  - `core/check.py:293, 299, 328`, `core/modelkeys.py:75`, `core/context.py:276`, `pipeline/outcomes.py:136`, `pipeline/orchestrator.py:201`, `analyzers/archive.py:50`, `checks/pdf/pdf_005_external_actions.py:26`, `safety/xml.py:112`, `logs.py:72`.
- **Recommendation:**
  - `pe.py`: return early with `if aon_o is None or aoo_o is None: return {}`; the 6 ignores go away.
  - `pdf_005:26`: annotate `m` explicitly as `re.Match[str]`.
  - For the rest, add a short rationale to the ignore line (`# type: ignore[x]  # why`). This is already done for `noqa` lines: 31 of 34 `noqa`s have a rationale.

### CR-17: Dead code and unwired validation
- **Category:** Clean code / Architecture. **Severity: minor.**
- **Location:** public APIs with no reference in `src`, `tests` or `tools`:
  - `core/registry.py:119` `CheckRegistry.validate_suppressions`. 05_ARCHITECTURE §7.2 says it will be called in the orchestrator. In reality an unknown `suppresses` target only gives a **warning** at run time (`pipeline/aggregate.py:282` `unknown_suppression_target`); the designed "error at start-up" behaviour is not implemented.
  - `core/registry.py:102` `CheckRegistry.for_type`
  - `safety/regexes.py:260-271` `keyword_ids` / `keywords` and `register_keywords` (never called)
  - `core/enums.py:156` `CheckStatus.is_evaluated`
  - `core/parsed.py:219` `PeModel.import_names`, `core/parsed.py:132` `PeSection.is_readable`
  - `pipeline/models_provider.py:95` `LazyModelProvider.is_applicable`
  - `checks/gen/_text.py:62` `TextIndex.is_binary`
  - `analyzers/_cfb.py:55` `CfbEntry.is_storage`

  Called only from tests: `safety/names.py:240, 248`, `scoring/validate.py:322` `schema_is_api_compatible`, `core/check.py:265` `CheckOutcome.from_drafts`.
- **Recommendation:**
  - Wire the `validate_suppressions` call into the orchestrator after the worker catalog and the CMB catalog are merged, or add it to `catalog_sync`.
  - Delete what is unused. If it is inside a frozen contract (`core/*`), note it as "deprecated" in the RFC-LOG.

### CR-18: Magic numbers and unparameterised thresholds in checks
- **Category:** Clean code / Configurability. **Severity: minor.**
- **Finding:**
  - Number of numeric literals other than 0, ±1 and 2 in function bodies: `checks` 484, `analyzers` 693, `reporting` 132, `scoring` 73. Most in the analyzers are format offsets, which is acceptable.
  - Only 31 check modules (49 calls) use `ctx.param()`; in the others the thresholds are hard-coded. Examples:
    - `checks/gen/gen_013_binary_padding.py:107-115` (`0.5` twice)
    - `checks/elf/elf_003_upx_packer.py:60` (`1 << 20`), `:74` (`11 <= l_info[10] <= 14`)
    - `checks/gen/gen_008_trailing_data.py:69` (`8 << 20`)
    - `checks/gen/gen_017_decoded_blob.py:76` (`64 * 1024`)
- **Recommendation:**
  - Define thresholds as `Final` constants at module top, with a name and their counterpart in the docstring.
  - Expose the ones analysts need to tune via `ctx.param("min_ratio", 0.5)`.
  - Move byte limits (`8 << 20`, `32 MB`) into `Limits` (see CR-05, the scan-window row).

### CR-19: Pattern ID naming does not follow the rule (WP-4)
- **Category:** Naming. **Severity: minor.**
- **Location:** 05_ARCHITECTURE §19.1 "pattern IDs are `UPPER_SNAKE_NN`".
  - `checks/scr/_patterns.py`: none of 159 IDs has the `_NN` suffix (e.g. `SCR_DYN_PS_IEX`, `SCR_DL_CERTUTIL`).
  - `checks/htm/_patterns.py`: 34 IDs without it (e.g. `HTM_SMG_BLOB`).
  - `checks/off/_patterns.py`: 30 IDs without it (e.g. `OFF_CMD_SHELL`).
  - The WP-3 families (gen, str, pe, elf) comply (e.g. `STR_LOLBIN_01`).
- **Recommendation:** during the registry migration (CR-02), validate `^[A-Z][A-Z0-9_]*_\d{2}$` in `PatternRegistry.register` and rename the WP-4 IDs. `Evidence.pattern_id` is visible in the report schema; the change should go into the CHANGELOG.

### CR-20: Check docstring template drift (the skeleton tool produces different headings)
- **Category:** Documentation. **Severity: minor.**
- **Measurement:** not a sample; all 194 modules were measured.
  - First line in the form `"<ID>: <title> (catalog x.y)."`: 183 modules match exactly, 10 carry an extra reference in the parentheses (e.g. `scr_015`: `(catalog 8.12, CL 6.9 CP-5)`), 1 module put an extra sentence on the first line (`pe/pe_005_rwx_section.py:1`).
  - Mismatches between the docstring ID and `@check(id=...)`: 0.
  - What/Why field 194/194, `Severity:` 194/194, `FP:` 194/194. The severity rationale is written on the `Severity:` line.
  - **Heading style is split in two:** `What/why:` (98 modules) and separate `What:` + `Why:` (96 modules).
  - `tools/new_check.py:47-49` produces a third style: `Why it matters:` / `Severity rationale:` / `False positives:`. **None of the existing 194 modules** use these headings.
  - 2 modules have a `Severity:` line that does not start with a level: `gen/gen_020_yara.py`, `arc/arc_008_entry_name_deception.py`.
- **Recommendation:**
  - Pick one template (proposal: `What:`, `Why:`, `Severity:`, `FP:`) and align `new_check.py` with it.
  - Add a docstring section check to `catalog_sync.py`: the four headings exist and the `Severity:` value matches `default_severity`.

### CR-21: Flags without descriptions in `scan --help`
- **Category:** Documentation / Explainability. **Severity: minor.**
- **Location:** the `cli/` argparse definitions. In the output of `malscope scan --help`, `--max-depth`, `--max-files`, `--enable`, `--disable`, `--yara-rules`, `--keep-extracted`, `--jobs`, `--follow-symlinks`, `--allow-root`, `--log-format` have no description. `docs/user/cli-reference.md` describes them.
- **Finding:** the CLI flag list matches the documentation exactly (compared by running it). Only the help text is missing.
- **Recommendation:** add `help=` to every flag; show the default with `%(default)s`. Write a small test comparing the CLI help with the documentation table.

### CR-22: A broad `except` in `safety/xml.py` labels every error as "dtd"
- **Category:** Error model. **Severity: minor.**
- **Location:** `safety/xml.py:82`. Lines: `except Exception as exc: raise XmlRejected("dtd") from exc`.
- **Finding:**
  - Only defusedxml exceptions are meant. But every error other than `MemoryError` (e.g. `UnicodeDecodeError`, `RecursionError`) is reported as "dtd", sending the analyst in the wrong direction.
  - The overall picture is reasonable: the project has 17 broad `except`s and most are in the boundary layers allowed by §19.1 (engine, walker, supervisor, service, cli). The `BaseException` blocks in `reporting/writer.py:41` and `pipeline/intake.py:249` clean up and re-raise; correct use.
- **Recommendation:** catch `defusedxml.DefusedXmlException` if available; classify other errors as `XmlRejected("malformed")`.

### CR-23: Test gaps (by layer)
- **Category:** Test. **Severity: minor.**
- **Measurement:** 556 test functions; 1099 tests with parametrisation.

  | Area | Test functions | Note |
  |---|---|---|
  | `unit/core` | 7 | 13 modules; few for `serde._decode` (cc≈37) and `registry` |
  | `unit/safety` | 15 | 11 modules; edge cases of `names`, `defang`, `bounded_io` |
  | `unit/worker` | 14 | Mock-heavy (7) |
  | `unit/cli` | 19 | Mock-heavy (18 monkeypatch) |
  | `checks/win` | 4 | 4 checks, ~1 test per check |
  | `checks/rtf` | 5 | 4 checks |
  | `checks/scr` | 15 | **23 checks**: some checks have no separate test, only a bulk table |
  | `checks/pe` | 44 | 34 checks |
  | `unit/scoring` | 88 | Good |

  - Every check ID appears at least once in the tests (194/194).
  - 3 tests without asserts; all three are deliberate "does not crash" smoke tests: `test_reporters.py:219`, `test_extractors.py:300`, `test_misc_analyzers.py:237`.
  - No excessive mocking; ~34 mock/monkeypatch uses in total, mostly in cli and worker.
  - Cross-layer gaps:
    1. No integration test for the extractor error path → `parse_errors` → GEN-012 chain (CR-07).
    2. ReDoS (CR-03).
    3. Tests run with `LocalModelProvider`, production with `LazyModelProvider` (CR-11).
    4. No cross-family test for the evidence-semantics difference (CR-04).
    5. `coverage fail_under = 85` cannot be verified; `pytest-cov` is not installed.
- **Recommendation:**
  - Require at least **one hit and one negative/FP** test per check. A "at least 2 cases for `<ID>` in the test file" check could be added to `catalog_sync`.
  - Add `assert result is not None` or at least a type check to the smoke tests.

### CR-24: The developer guide does not describe the real code
- **Category:** Documentation. **Severity: minor.**
- **Location:** `docs/dev/writing-a-check.md:101-128, 276`.
- **Finding:**
  - The guide teaches `PATTERNS.register`, `register_keywords` and `ctx.patterns.search_text`; no check uses them (CR-02).
  - It **never mentions** the helpers actually used: `gen/_base` (`ev`, `finish`) and `scr/_common` (`outcome`, `match_evidence`).
  - The examples use `from malscope.core import check, ...`; all 184 checks use submodule imports (`malscope.core.check`).
- **Recommendation:** after CR-02 and CR-04 are done, rewrite the guide around the single shared helper package. Until then, add a "current state" note to the guide.

### CR-25: seclint warnings do not block the gate
- **Category:** Process. **Severity: nit.**
- **Location:** `tools/seclint.py`. SL012 gives 223 warnings but the gate counts as green ("Integration: seclint fixes; all gates green").
- **Recommendation:** until the migration is done, cap the warning count (`--max-warnings 223`); the number can only go down. Make the rule an error once the migration is finished.

### CR-26: Python version support is tested only on 3.13
- **Category:** Packaging. **Severity: nit.**
- **Location:** `pyproject.toml:10` `requires-python = ">=3.11"`, classifiers 3.11-3.13; only Python 3.13 is in the environment.
- **Finding:** the AST scan found no 3.12+ syntax or APIs (PEP 695 `type`/generic syntax, `itertools.batched`, `Path.walk`, `typing.override`). `tomllib` is compatible with 3.11. Still, without a CI matrix the claim is unverified.
- **Recommendation:** set up a 3.11 and 3.13 matrix in CI. Ruff `target-version = "py311"` is already correct.

### CR-27: Small inconsistencies
- **Category:** Clean code. **Severity: nit.**
- **Finding:**
  - The `checks/gen/_regex.py:3-4` docstring says "Until it lands"; stale.
  - The name `mask_user` is defined in two places with two different signatures (`off/_common.py:103` `(value)`, `str/str_021_pdb_path.py:37` `(path)`).
  - The phrase "and a test helper" in the production module docstring `extractors/builtin.py:1`.
  - An empty `[project.entry-points."malscope.checks"]` table at `pyproject.toml:46`; explained with a comment line, not a problem.
- **Recommendation:** clean up as part of CR-04 and CR-05.

---

## 3. What is done well (keep it)

- `mypy --strict` 0 errors, a broad ruff rule set (D, ANN, S, PTH, ...) clean. 91% of `noqa` lines (31/34) have a rationale.
- 100% docstring coverage: modules 359/359, public functions 782/782, public classes 232/232. The content of check docstrings (what, why, severity, FP) is complete.
- The catalog and the registry are fully in sync; the `catalog_sync` gate is valuable.
- The four import-linter contracts are violation-free, including transitive imports. The orchestrator/worker separation (RV-01) is really preserved: `pipeline` starts the worker only through the supervisor and by a module-name string.
- The analyzer error model is normalised in a single place (`models_provider.py:135-151`).
- Check function and module naming follows the rule 194/194 (`<fam>_<nnn>_<name>.py`, `<fam>_<name>()`).
- Low mock usage in tests; tests work with real fixture builders.

---

## 4. Quick wins (what one developer can do in 1-2 hours)

1. **CR-01:** Add a root `README.md`; write the from-source installation and the `PYTHONPATH=src python -m malscope` note in `installation.md`, fix the `-I` warning. (~30 min)
2. **CR-09:** Add `.gitignore`, run `git rm -r --cached '**/__pycache__'`, add `LICENSE`. (~15 min)
3. **CR-05 (partial):** Replace the definitions `scr/_common.EXEC_EXT/DOC_EXT/ARCHIVE_EXT`, `gen/_magic.EXEC_EXT`, `gen/_names.DOC_EXT` and `gen_006.RISKY_EXT` with imports from `safety.names`; do the same for `CONTAINER_TYPES`. Behaviour does not change because the sets are identical. (~30 min)
4. **CR-03 (partial):** Make the `test_wp3_redos` threshold ratio-based or add a prefilter to `IOC_LEGIT_ABUSE_01`; remove the flaky test. (~30 min)
5. **CR-16:** Add an early return for the 6 `type: ignore[operator]` in `analyzers/pe.py`. (~15 min)
6. **CR-14:** Add a rationale to the 3 unjustified `noqa: C901` lines. (~5 min)
7. **CR-20:** Align the `tools/new_check.py` template with the existing `What:` / `Why:` / `Severity:` / `FP:` headings; fix the `Severity:` line of `gen_020` and `arc_008`. (~15 min)
8. **CR-21:** Add `help=` to the 10 flags of the `scan` subcommand. (~20 min)
9. **CR-22:** Fix the exception classification in `safety/xml.py:82`. (~10 min)
10. **CR-10:** Align `OPTIONAL_PACKAGES` with the extras and add an equality test. (~20 min)
11. **CR-27:** Fix the stale docstrings (`gen/_regex.py`, `extractors/builtin.py`). (~5 min)

## 5. Structural improvements

1. **A single regex registry (CR-02, CR-03, CR-19, CR-25):**
   - Move `gen/_regex`, the `scr/htm/off` `_compile` dicts and plain `re.compile` uses into `safety.regexes.PATTERNS`.
   - Enforce the ID format in the registry.
   - Give ST-30 real coverage, make SL012 an error.
   - Estimated 1-2 days, mechanical.
2. **A shared check core (CR-04, CR-05):**
   - Create `evidence.py`, `outcome.py`, `text.py` (mask, refang, host) and `lolbins.py` under `checks/_shared/`.
   - Tie evidence dedup and ordering to a single semantics. The ideal place is the engine's `FindingDraft` validation.
   - Remove the cross-family `scr._common` dependency.
   - Estimated 2-3 days; should be done together with golden-report tests, because the report output will change.
3. **Take parsing and decoding out of checks (CR-06):**
   - Move the format-end finders to `analyzers` or `extractors/binary.format_end`.
   - Unify the magic table in `typedetect`.
   - Make the GEN-017 and SCR decode logic work via `ctx.children`.
   - Add a seclint rule "no `struct`/`zlib`/`base64` under `checks/`".
4. **Extractor error model (CR-07):** add an `ExtractionIssue` event; the walker wires it to `parse_errors` and GEN-012. Write an integration test.
5. **Layer and cycle clean-up (CR-11, CR-12, CR-13):**
   - Move the worker-side pipeline modules into a separate package.
   - Break the `core ↔ safety` cycle.
   - Take the test helpers out of production.
   - Add a `layers` contract and put the AST-based contract test in CI.
6. **Generating the config documentation from the source (CR-08):** generate a configuration document from `defaults.toml` and the loader schema; keep it in sync with a gate similar to `catalog_sync`.
7. **A reporting view model (CR-15):** produce the tables and truncation rules once in `view.py`; console, markdown and html only render.
8. **CI and pre-commit (CR-09, CR-26):** a 3.11 and 3.13 matrix; black, ruff, mypy, pytest (coverage ≥ 85), seclint, catalog_sync and the contract test. Run the same gates locally with pre-commit.
