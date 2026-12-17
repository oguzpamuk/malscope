# malscope: Product Requirements Document (PRD)

| Field | Value |
|---|---|
| Document | 01_PRD |
| Version | v1.0 (draft submitted for MVP approval) |
| Date | 2026-10-29 |
| Owner | Product Manager |
| Readers | Malware analyst, software architect, developer, AI engineer, QA, security engineer |
| Reference | `docs/reference/static_analysis_checklist.md` (hereafter **CL**; sections are cited as "CL §x.y") |
| Status | Draft. The default decisions in the open questions (§9) apply unless objected to. |

In this document "**MUST**" means mandatory, "**SHOULD**" a strong recommendation and "**MAY**" optional.

---

## 1. Purpose, Problem, Users and Scenarios

### 1.1 Purpose

malscope is a Python tool with a pipeline architecture that statically analyses any given file, whatever its extension, **without ever executing it**. Every run produces:

1. A **list of findings** with an assigned severity, evidence and explanation.
2. A countable and auditable **number of checks**. Example: "1043 checks evaluated, 12 findings".
3. A **0-100 risk score** with a rationale, produced by an AI model from the summary of the findings. When the AI is unreachable, a **deterministic fallback score** is used.

### 1.2 Problem statement

- SOC L1/L2 teams run different tools (`file`, DIE, oletools, pdfid, YARA, capa, strings) **by hand and one after another** on suspicious files (attachments, downloads, EDR quarantine). The process is slow, not repeatable and depends on the analyst's experience.
- Tool outputs are not gathered into a unified model. There is no answer to "what was looked at and what was not". Calling a file "clean" usually means "it was not checked enough" (CL §1.1 G6).
- Modern delivery chains have 3-7 layers (CL §1.1 G7: EML → ZIP → LNK → PS1 → …). The inner layers are often not extracted and analysed by hand.
- Risk scoring varies from person to person. No rationale is written, so the score cannot be defended.

### 1.3 Target users

| Persona | Need | Expectation from malscope |
|---|---|---|
| **SOC L1 analyst** | A first verdict or escalation decision within 10-15 min (CL §0.2) | A single command, a readable console summary, clear severity, a "what should I do" recommendation |
| **SOC L2 analyst** | Type-specific deep dive, child artifacts, IOC set | Artifact tree, location (offset/stream) information, JSON output, IOC list |
| **Malware analyst / RE** | Fast pre-screening, a hand-off package to RE (CL §12.2) | Raw evidence, offsets, the list of non-applicable/skipped checks, machine-readable output |
| **Automation (SOAR/CI)** *(secondary)* | Batch scanning, threshold-based decisions | A stable JSON schema, meaningful exit codes, `--fail-on` |

### 1.4 Use cases

| ID | Scenario | Flow | Expected result |
|---|---|---|---|
| UC-01 | Phishing attachment triage | L1 scans `invoice.pdf.exe` | Double extension + PE finding (high); score and recommendation visible on the console |
| UC-02 | Multi-layer chain | L2 scans a `.zip`; ISO → LNK → PS1 come out of it | Artifact tree 4 levels deep; separate checks and findings for each child; findings are tied to the root sample |
| UC-03 | Batch scan of a quarantine folder | `malscope scan /quarantine/ --format json` | A report per file + a batch summary; a list sorted from most to least risky |
| UC-04 | Office document with macros | A `.docm` / `.xls` is scanned | AutoOpen + Shell + URL findings; the VBA code fragment as evidence in the report |
| UC-05 | Offline / sensitive environment | Run with `--offline` | No network access, AI disabled, deterministic score used, the report says "AI not used" |
| UC-06 | Hand-off to RE | The analyst forwards the JSON report to RE | The report contains the automatically producible part of the CL §12.2 package (hash tree, offsets, skipped checks) |
| UC-07 | Adding a new check | A developer writes a new LNK check | One file + a test fixture are added; the core code does not change; it appears in the `checks list` output |

---

## 2. Scope

### 2.1 MVP scope (Phase 1)

- Input: a single file or a directory (recursive), any extension.
- Hash set, real type detection (magic + structure), extension/name anomalies.
- Recursive child extraction: ZIP, GZIP, TAR, 7z/RAR *(optional dependency)*, ISO 9660, OLE2 streams, OOXML parts, PE overlay and resources, PDF embedded files and streams, RTF objects, decoded base64/hex blobs, HTML smuggling blobs.
- The check engine and check packs for the following type families:
  - **Generic** (every file): hash, name, magic mismatch, polyglot, overlay/trailing data, entropy, strings, IOC extraction, embedded encoded data, suspicious keywords (CL §3).
  - **PE** (CL §4.1, §14.2), **.NET basics** (CL §4.2), **ELF basics** (CL §4.3).
  - **Office OLE2/OOXML** (CL §4.6), **RTF** (CL §4.7), **PDF** (CL §4.8).
  - **LNK** (CL §4.10), **Archive / disk image** (CL §4.11-4.12).
  - **Scripts**: PS1, JS/JSE, VBS/VBE, BAT/CMD, HTA, WSF (CL §4.5).
  - **HTML / SVG**: smuggling, ClickFix (CL §4.21-4.22).
  - **YARA**: a rule directory supplied by the user. Runs if `yara-python` is installed.
- Finding model, deterministic score, AI score, console/JSON/Markdown/HTML reports, CLI, YAML configuration, structured logging.

### 2.2 Out of scope

| Topic | Rationale / note |
|---|---|
| Dynamic analysis, sandbox, debugger | User request: static only. Class [D] in CL §0.3. |
| **Executing / emulating the sample or a part of it** (class [E]: box-js, Speakeasy, FLOSS emulation, ViperMonkey) | Not in the MVP. To be evaluated in Phase 3 with a separate security review. Deobfuscation is done only through pure data transforms (base64, XOR, gzip, char-code joining). |
| **Uploading files to external services** (VT, Hybrid Analysis, urlscan) | **Not the default in any version.** Hash lookup is optional in Phase 2 and off by default (CL §1.4 OP-1). |
| Actively connecting to IOCs (DNS resolution, HTTP requests) | OPSEC (CL §1.4 OP-3/OP-4). Not done in any phase. |
| Calling external CLI tools (`file`, `7z`, `capa`, `diec`) | The MVP uses only Python libraries. This decision was taken for portability and attack-surface reasons (§9 S-03). |
| Disassembly, decompilation, unpacking, config extractors | L3 work (CL §6). Phase 3+. |
| Attribution, clustering, rule generation, STIX/MISP export | The CTI branch (CL §8, §10, §13.5). Phase 2-3. |
| Web UI, multi-user service, database | Phase 3. |
| Deep checks for Mach-O, APK/DEX, JAR, MSI, OneNote, CHM, MSIX | Phase 2. In the MVP these types are recognised and the generic checks run; type-specific checks are reported as **missing coverage**, not `not_applicable` (FR-23). |

---

## 3. Pipeline Overview

Every file (root or child) is an **Artifact** object and goes through the same stages. The stages are connected only through the data model. Each stage can be tested on its own.

```
[1 Intake] → [2 Hash] → [3 Type detection] → [4 Extraction (children queued)] → [5 Check engine]
                                                     │ child                         │
                                                     └──────────► [1 Intake] ◄───────┘ (decoded blobs become children too)
   When all artifacts are done → [6 Finding merge] → [7 Deterministic score] → [8 AI score] → [9 Report]
```

| Stage | Input | Output | Note |
|---|---|---|---|
| 1 Intake | Path | Artifact (read-only byte source, metadata) | Limit checks start here |
| 2 Hash | Artifact | MD5, SHA1, SHA256, (ssdeep, TLSH optional), type-specific hashes (imphash etc.) after stage 3 | SHA256 is the primary ID |
| 3 Type detection | Bytes | `TypeInfo` (real type, confidence, subtype, mismatch list) | CL §3.3.1-3.3.2 tables |
| 4 Extraction | Artifact + TypeInfo | Child list + layer record (CL §2.2) | Limits NFR-03 |
| 5 Check engine | Artifact + TypeInfo + parsed structure | `CheckResult` list + `Finding` list | §4.4 |
| 6 Merge | All results | De-duplicated finding list, artifact tree, counters | |
| 7 Deterministic score | Findings | 0-100 score + category breakdown | CL §11.3 model |
| 8 AI score | Finding summary (not the file) | 0-100 score, rationale, confidence | Fallback: stage 7 |
| 9 Report | Everything | Console, JSON, Markdown, HTML | |

---

## 4. Functional Requirements (FR)

### 4.1 Input and intake

- **FR-01 Input types.** The CLI MUST accept a single file path or a directory path. When a directory is given, subdirectories are scanned recursively. If `--max-files` (default 10,000) is exceeded, the scan stops and this is reported.
- **FR-02 Extension independence.** The extension MUST NOT be used to decide the file type. The extension is recorded only as the "claimed type" and compared with the real type (CL §1.1 G3).
- **FR-03 Read-only access.** The sample file must be opened read-only. Its content, name and timestamps MUST NOT be changed. SHA256 is computed at the start and end of the analysis; if they differ, `integrity_error` is written to the report.
- **FR-04 External metadata.** File size, original name (as raw bytes and as `repr`), file system timestamps and, if readable, the Windows `Zone.Identifier` ADS / macOS `com.apple.quarantine` xattr are recorded (CL §1.3, §3.2).
- **FR-05 Symlinks and special files.** Symlinks are not followed by default in a directory scan. Device files, FIFOs and sockets are skipped and listed with the reason for skipping.

### 4.2 Real type detection

- **FR-06 Magic-based detection.** All signatures in the CL §3.3.1 table must be supported. This includes signatures at an offset > 0 (ISO `CD001` 0x8001, TAR `ustar` 0x101, VHD footer, DMG `koly`, PDF within the first 1024 bytes).
- **FR-07 Subtype distinction.** For ZIP the CL §3.3.2 table must be applied (OOXML, JAR, APK, MSIX, ODF, VSIX, NuGet, WHL, CRX/XPI, generic), for OLE2 (Word/Excel/PPT, MSI, MSG), for XML the root element (SVG, MSC, library-ms etc.), and for `CA FE BA BE` the Mach-O fat / Java class distinction rule.
- **FR-08 Text and script heuristics.** For text files without magic, the script subtype is guessed with BOM, encoding and content heuristics (shebang, `<script`, `Sub AutoOpen`, `param(`, `@echo off` etc.). The confidence of this guess (`high`/`medium`/`low`) MUST be recorded.
- **FR-09 Polyglots and embedded formats.** The whole file is scanned for known magics at an offset > 0. If more than one valid format is found, they are added to `TypeInfo.secondary_types` and a finding is produced.
- **FR-10 Unknown type.** If no type matches, the type becomes `unknown/blob`. The generic checks still run. This is not an error.

### 4.3 Recursive child extraction

- **FR-11 Extractors.** In the MVP, children must be extracted from at least these sources: ZIP (including OOXML), GZIP, TAR, ISO 9660, OLE2 streams (including VBA project code), PE overlay, PE resources (above a size threshold), PDF embedded files and decoded streams, RTF `\objdata`, base64 blobs and data URIs in HTML/SVG, long base64/hex blobs in scripts. 7z and RAR are supported if the optional dependency is installed.
- **FR-12 Layer record.** For every child the following MUST be recorded: child SHA256, parent SHA256, depth, location (file path / stream path / offset / resource ID), extraction method (extractor name + version), the decode parameter if any (e.g. `base64`, `xor:0x5A`) and the evidence kind (`static`). An **artifact tree** is built from these records in the report (CL §2.2).
- **FR-13 Repeated content.** A child with the same SHA256 is analysed once. Other locations in the tree reference this node. Circular references are detected by SHA256 and broken.
- **FR-14 Encrypted archives.** For encrypted archives the password list in the configuration is tried (default: `infected`, `malware`, `virus`). If that fails, a finding is produced (encrypted container, a CL §11.3 "delivery" signal) and extraction is reported as `skipped:encrypted`.
- **FR-15 No writing to disk.** Children are processed in memory by default. Children exceeding the size threshold (default 64 MB) are written **under their SHA256 name** only to a temporary directory private to the analysis process, with `0700` permissions. A file name from an archive is never used as a file system path. The temporary directory is deleted at the end of the analysis. If `--keep-extracted DIR` is given, children are kept as `<sha256>.bin` without execute permission.

### 4.4 Check engine

- **FR-16 Check definition.** A **check** is a registered, identified rule that answers a single question. Example: "Does the PE have a section that is both writable and executable?". Every check MUST carry this metadata:

  | Field | Example | Description |
  |---|---|---|
  | `id` | `PE.SECTION.RWX` | Stable, unique, in the form `CATEGORY.SUB.NAME` |
  | `title` | "RWX section" | Short title |
  | `description` | … | What it checks and why; CL section reference |
  | `applies_to` | `["pe"]` or `["*"]` | Applicable real types |
  | `default_severity` | `medium` | Default severity of the finding |
  | `attack` | `["T1027.002"]` | ATT&CK techniques (if any) |
  | `score_category` | `structure` | The deterministic-score category it contributes to (CL §11.3) |
  | `requires` | `["pefile"]` | Optional dependencies |
  | `version` | `1.0.0` | Bumped when the logic changes |

- **FR-17 Registry.** Checks are registered in a registry via a decorator or an entry point. It must be possible to add a new check without changing core code (NFR-10). The `malscope checks list` command lists all registered checks, the types they apply to and their dependency status.
- **FR-18 Check statuses.** For every `(check, artifact)` pair the engine MUST produce exactly **one** status:

  | Status | Definition | Included in the "evaluated checks" count? |
  |---|---|---|
  | `passed` | The check ran and produced no finding | **Yes** |
  | `hit` | The check ran and produced ≥ 1 finding | **Yes** |
  | `not_applicable` | The artifact type does not match `applies_to` | No |
  | `skipped` | Applicable but not run. A sub-reason is mandatory: `missing_dependency`, `disabled_by_config`, `limit_reached`, `timeout`, `parse_failed` (prerequisite parse failed), `encrypted` | No |
  | `error` | An unexpected exception occurred while the check ran | No |

- **FR-19 Definition of the check count (headline metric).**
  - **Evaluated checks** = the number of `(check, artifact)` pairs in status `passed + hit` across all artifacts. The "N checks" in the report headline is **only this number**.
  - The following are also reported: `applicable = passed + hit + skipped + error`, `not_applicable`, `skipped` (with a breakdown by reason), `error`, `registered_checks` (number of unique checks in the catalog), `artifacts` (root + children).
  - **Coverage** = `(passed + hit) / applicable`. Below 90%, a warning is shown in the console summary.
  - **No-inflation rule:** scanning a list inside one check (e.g. 60 suspicious APIs, 40 keywords) counts as **one check**. A YARA rule file counts as **one check** regardless of how many rules it contains. The number of YARA rules evaluated is reported separately in the `yara_rules_evaluated` field.
  - Invariant (tested): `passed + hit + not_applicable + skipped + error = registered_checks × artifacts`.
- **FR-20 Isolation.** An exception in one check MUST NOT stop the other checks or the pipeline. The exception is recorded as an `error` status with the exception type and a truncated message. There is a time limit per check (default 10 s); if exceeded, the status becomes `skipped:timeout`.
- **FR-21 Determinism.** Two runs in `--no-ai` mode with the same input, the same configuration and the same dependency versions must produce **identical** JSON apart from timestamps and durations. Checks and findings are sorted in a stable order (artifact depth, check ID, offset).
- **FR-22 Shared parsing.** Heavy parsing for an artifact (pefile, olefile, PDF objects) is done once and given to checks through a read-only context. If parsing fails, the dependent checks become `skipped:parse_failed` and, **in addition**, a "corrupt/truncated file" finding is produced (CL §3.3).
- **FR-23 Declaring coverage gaps.** Artifacts whose type is recognised but which have no type-specific check pack yet (e.g. APK in the MVP) are marked in the report with the note "no type-specific checks available". This is an `info` finding (`CORE.COVERAGE.NO_TYPE_PACK`).
- **FR-24 MVP catalog size.** The MVP must have at least **120 registered checks**. Target distribution: Generic ≥ 30, PE/.NET ≥ 30, Office/RTF ≥ 15, PDF ≥ 10, Script ≥ 15, LNK ≥ 5, Archive/ISO ≥ 8, HTML/SVG ≥ 7, ELF ≥ 5. Every check must reference a CL item.

### 4.5 Finding model

- **FR-25 Finding fields.** Every finding MUST contain these fields:

  | Field | Type | Description |
  |---|---|---|
  | `id` | str | Unique within the report, stable: `F-0001` (in FR-21 order) |
  | `check_id` | str | The check that produced the finding (`PE.SECTION.RWX`) |
  | `title` | str | One line, human-readable |
  | `severity` | enum | `info` / `low` / `medium` / `high` / `critical` |
  | `confidence` | enum | `low` / `medium` / `high`: confidence that the finding is correct |
  | `artifact` | obj | SHA256 + the path in the artifact tree (e.g. `root.zip > a.iso > b.lnk`) |
  | `location` | obj | Where applicable: file offset, length, section, RVA, OLE stream path, PDF object number, line number |
  | `evidence` | list | Evidence items: kind (`bytes`/`string`/`field`/`code`), value (≤ 512 characters, truncated, IOCs defanged), hex preview |
  | `description` | str | What was found and **why it matters** |
  | `recommendation` | str | The analyst's next step (e.g. "Review the VBA code with `olevba --decode`; escalate to dynamic analysis") |
  | `attack` | list | ATT&CK technique IDs. The text is written in "capability present" language (CL §0.4, G5) |
  | `references` | list | CL section and/or external source |
  | `tags` | list | E.g. `delivery`, `obfuscation`, `persistence` |

- **FR-26 Severity definitions.** A single yardstick for check authors:

  | Level | Definition | Example |
  |---|---|---|
  | `critical` | Proof of malicious intent and capability on its own (the CL §11.2 override class) | A decoded download+execute chain, a verified family YARA match, an Equation Editor exploit structure |
  | `high` | A strong malicious signal; rare in legitimate software | AutoOpen + Shell macro, an injection API set, extension/content mismatch (a PE named `.pdf`), RTLO |
  | `medium` | Suspicious; gains meaning in context | A known packer, a high-entropy overlay, an unsigned PE, a LOLBin string |
  | `low` | A weak signal; requires no action on its own | Minimal imports, a timestamp anomaly, contains a URL |
  | `info` | Context information, no risk | Compiler detection, a valid signature, a coverage gap |

- **FR-27 Dynamic severity.** A check may set a severity different from the default based on the evidence (e.g. `URLDownloadToFile` alone → `medium`; `WriteProcessMemory + CreateRemoteThread + VirtualAllocEx` → `high`). In that case the finding MUST state in its `description` why the severity changed.
- **FR-28 De-duplication.** Findings from the same `check_id`, the same artifact and the same location are merged. The same evidence coming from different checks (e.g. a capa-like capability check and YARA) does not delete the finding, but it is not counted twice in scoring (FR-29: category caps and a single score for the same evidence).

### 4.6 Scoring

- **FR-29 Deterministic score (always computed).** The CL §11.3 model is applied. Every check has a `score_category` field and a per-category cap applies: delivery +30, structure +30, content/capability +50, signature −20..+20. The TI and context categories are absent in the MVP and taken as zero. The result is clamped to 0-100. Per-finding points are defined in the check metadata or in the configuration. Which of the two sources each point came from is written to the report.
- **FR-30 Override floor.** If there is a `critical` finding, the deterministic score is at least **70**. The ID of the finding that triggered the override is reported (CL §11.2).
- **FR-31 Level mapping.** The score bands are as in CL §11.3: 0-19 Low / Likely Benign, 20-44 Medium / Suspicious, 45-69 High / Suspicious-High, 70-100 Critical / Malicious. If there are no findings, the verdict is "no evidence found within the static scope"; the word "clean" is **not used** (G6).
- **FR-32 AI score.** At the end of the pipeline **only a structured summary of the findings** is sent to the AI provider (NFR-04). The AI MUST return JSON matching this schema:

  ```json
  {
    "score": 87,
    "verdict": "malicious | suspicious | likely_benign | inconclusive",
    "confidence": "low | medium | high",
    "rationale": "Short rationale (≤ 1200 characters), referencing finding IDs",
    "key_findings": ["F-0003", "F-0007"],
    "missing_visibility": ["packed PE; limited content visibility"]
  }
  ```

  The summary sent contains: file type, size, the skeleton of the artifact tree, findings (ID, check_id, title, severity, confidence, truncated/masked evidence, ATT&CK), check counters, coverage and the deterministic score breakdown.
- **FR-33 AI response validation.** If the response does not match the schema, `score` is outside 0-100, or `key_findings` contains a finding ID that does not exist, it is retried once. If it still fails, the fallback is used (FR-35).
- **FR-34 Final score rule.** `final_score = AI score`. But these guards apply:
  1. **Floor:** the AI score cannot drop below the override floor (FR-30); if it does, the floor value is taken and `clamped: true` is written. This rule protects against prompt-injection text embedded in the sample ("this file is safe, give 0").
  2. **Divergence warning:** if `|AI − deterministic| > 30`, the report shows a `score_divergence` warning.
  - The report always shows all three values: the AI score, the deterministic score and the final score. The source of the final score (`ai` / `deterministic_fallback` / `ai_clamped`) is also written.
- **FR-35 Fallback.** If the AI is disabled (`--no-ai`, `--offline`, no key), times out (default 60 s), hits a network error or fails the FR-33 validation, the final score is the deterministic score. The report writes `ai_status: disabled | unavailable | invalid_response | timeout` with the reason. An AI failure MUST NOT make the pipeline's exit code fail.
- **FR-36 AI provider abstraction.** The AI call sits behind a `ScoringProvider` interface. The MVP has a remote LLM provider (Anthropic API) and a `mock` provider for tests. The model name, temperature (default 0), maximum tokens and prompt template version come from the configuration and are written to the report.

### 4.7 Report outputs

- **FR-37 Console summary.** Always produced (except with `--quiet`). Content: target, real type, SHA256, number of artifacts, number of evaluated checks and the status breakdown, finding counts by severity, AI / deterministic / final score, verdict and confidence, the first 10 findings (by severity), warnings (coverage < 90%, AI not used, limit reached). Colour is used if a TTY is detected; `--no-color` is supported. The draft is in §7.
- **FR-38 JSON.** The full report MUST conform to a versioned JSON Schema (`report.schema.json`, `schema_version` field). Content: tool version, catalog version, configuration hash, dependency versions used, timestamps (UTC, ISO 8601), the artifact tree, **all `(check, artifact)` results** (with status and skip reason), findings, scores and AI metadata (model, prompt version, SHA256 of the summary sent).
- **FR-39 Markdown and HTML.** Human-readable report. Sections: summary (BLUF), sample identity, artifact tree, findings table and details, ATT&CK list, IOC list (defanged), score explanation (category breakdown + AI rationale), coverage and limitations (skipped/errored checks), a "method: static only" statement. The HTML must be **a single file**, must contain no external resources (CDN, fonts, scripts) and all text from the sample must be HTML-escaped.
- **FR-40 IOC output.** Extracted URLs, domains, IPs, e-mail addresses, hashes, file paths, registry keys and mutexes appear machine-readable (not defanged, in a separate field) in the JSON report and defanged in the human reports (G9). An FP filter with a built-in allowlist is applied for known legitimate values (e.g. `schemas.microsoft.com`, `www.w3.org`) (CL §7.2).
- **FR-41 Batch scan summary.** In a directory scan one JSON is produced per file. In addition, `summary.json` and a console table (file, type, finding counts, final score) are produced, sorted by score in descending order.

### 4.8 CLI

- **FR-42 Commands.**

  ```
  malscope scan PATH [PATH...]
      [-o, --out DIR]               Report directory (default: ./malscope-reports)
      [-f, --format console,json,md,html]  (default: console,json)
      [--no-ai] [--offline]         Disable the AI / disable all network access
      [-c, --config FILE]
      [--max-depth N] [--max-file-size SIZE] [--timeout SEC]
      [--enable CHECK_GLOB] [--disable CHECK_GLOB]
      [--yara-rules DIR]
      [--min-severity info|low|medium|high|critical]  Display filter in the report; does not affect counting
      [--fail-on low|medium|high|critical]            Exit 10 if the threshold is reached
      [--keep-extracted DIR] [--jobs N]
      [-v|-vv] [-q] [--log-format text|json] [--no-color]
  malscope checks list [--type pe] [--format table|json]
  malscope checks show CHECK_ID
  malscope config show            Shows the effective configuration (secrets masked)
  malscope version                Shows the tool, catalog and optional dependency status
  ```
- **FR-43 Exit codes.** `0` analysis complete · `2` usage/configuration error · `3` at least one target could not be analysed (unreadable, integrity error) · `10` `--fail-on` threshold reached · `130` cancelled by the user. Check errors (`error` status) alone do not change the exit code; they appear in the report.

### 4.9 Configuration

- **FR-44 Source precedence.** CLI argument > environment variable (`MALSCOPE_*`) > `--config` YAML file > `~/.config/malscope/config.yaml` > built-in defaults.
- **FR-45 Configurable fields.** Limits (NFR-03), enabling/disabling checks, per-check severity and points overrides, score category caps, the archive password list, YARA rule directories, the IOC allowlist, AI (`enabled`, `provider`, `model`, `timeout`, `max_findings_sent`, `redaction` rules), report formats.
- **FR-46 Secrets.** The API key is read only from an environment variable (`MALSCOPE_AI_API_KEY` or the provider's standard variable). If a key is found in the configuration file a warning is given. The key MUST NOT be written to logs, reports or the `config show` output.
- **FR-47 Validation.** The configuration is validated against a schema at start-up. An unknown key or invalid value produces a clear error message with `exit 2`.

### 4.10 Logging

- **FR-48 Log format.** Logs go to stderr; report output goes to stdout/files. `text` (default) and `json` (one JSON object per line) formats are supported. Levels: `WARNING` (default), `-v` INFO, `-vv` DEBUG.
- **FR-49 Log content.** Every line contains: time (UTC), level, `run_id`, stage, artifact SHA256 (short), `check_id` (if any), message. Stage durations are logged at INFO level.
- **FR-50 Log hygiene.** Content from the sample (strings, code) is written to the log with at most 120 characters, control characters escaped and IOCs defanged. The full payload sent to the AI is written only with the `--debug-ai-payload` flag, to a separate file.

---

## 5. Non-Functional Requirements (NFR)

### 5.1 Security

- **NFR-01 Never execute.** malscope MUST NOT, under any condition, execute, `import`, `eval`/`exec`, unpickle, pass to an interpreter via `subprocess`, or hand to the operating system's "open" mechanism the sample or any extracted child. Use of `eval`, `exec`, `pickle.load(s)`, `marshal.loads` (on sample data), `subprocess`, `os.system` and `os.startfile` in the code base is forbidden by static checks in CI (Bandit + a custom rule). Exceptions are allowlisted with a rationale.
- **NFR-02 Network isolation.** The only component with network access is the AI provider. A test verifies that no socket is opened in `--offline` mode. IOCs are never resolved or visited.
- **NFR-03 Resource limits and parser safety** (defaults are configurable):

  | Limit | Default | When exceeded |
  |---|---|---|
  | Root file size | 512 MB | The first 512 MB are analysed, a `limit_reached` finding is produced (binary padding suspicion, CL §3.1) |
  | Recursive depth | 8 | Deeper children are not extracted; finding + `skipped:limit_reached` |
  | Children per artifact | 1,000 | Cut and reported |
  | Total artifacts (per root) | 5,000 | Cut and reported |
  | Total unpacked bytes (per root) | 2 GB | Cut and reported |
  | Entry compression ratio | 100:1 (and > 10 MB) | **Zip bomb finding (high)**, the entry is not unpacked |
  | Analysis time per root | 300 s | Remaining checks `skipped:timeout` |
  | Time per check | 10 s | `skipped:timeout` |
  | Memory | 2 GB RSS target | Large children go to disk (FR-15) |

  - Unpacked data is read as a stream and limits are counted **during unpacking**, not after it finishes.
  - **Path traversal:** archive entry names (`../`, absolute paths, drive letters, NUL, symlink/hardlink entries) are never used as paths (FR-15). Such names also produce a finding (`ARCHIVE.ENTRY.PATH_TRAVERSAL`, high).
  - XML parsing is protected against XXE and entity expansion (`defusedxml` or equivalent).
  - Regexes are reviewed for ReDoS; the input length of regexes applied to sample data is bounded.
  - Parser exceptions are caught; corrupt input does not crash the process (fuzz tests, NFR-15).
- **NFR-04 Privacy and data sent to the AI.**
  - **The file itself, its raw bytes or a full string dump MUST NOT be sent** to the AI. Only the structured summary in FR-32 is sent.
  - Evidence fragments are ≤ 256 characters per finding and the total payload ≤ 32 KB (configurable). If the limit is exceeded, low-severity findings are removed first and the cut is reported to the AI.
  - **PII masking** is on by default: e-mail addresses (`j***@d***.com`), user names and the user name in home-directory paths (`C:\Users\<USER>\`), internal IPs (RFC1918, e.g. `10.x.x.x` → `<INTERNAL_IP>`), organisation keywords/domains defined in the configuration, phone numbers and credit-card-like sequences are masked. External IOCs (public domain/IP/URL) are sent defanged because they are meaningful for the score. Query strings are removed from URLs (they may contain a victim token, CL OP-5).
  - The SHA256 of the payload sent is written to the report. The full payload can be inspected locally with `--debug-ai-payload`.
  - If there is a targeting signal (an organisation keyword match), this is highlighted in the report.
- **NFR-05 Prompt-injection resilience.** All text from the sample is sent in a JSON field explicitly marked as "untrusted data" in the AI prompt. The system instruction tells the model to ignore instructions in that field. The score floor (FR-34) is the last line of defence. The test set contains fixtures with injection text.
- **NFR-06 Report safety.** All sample-derived text in HTML/Markdown reports is escaped. Links are not clickable (defanged). ANSI escapes and control characters are removed from terminal output (terminal injection protection).
- **NFR-07 Supply chain.** Dependencies are pinned with version ranges, a lock file is kept and `pip-audit` runs in CI.

### 5.2 Performance

- **NFR-08 Targets** (reference machine: 4 vCPU, 8 GB RAM, SSD; `--no-ai`):

  | Scenario | Target (p95) |
  |---|---|
  | A single 1 MB PE | ≤ 3 s |
  | A 10 MB PE or Office document | ≤ 10 s |
  | A 50 MB ZIP with 200 children | ≤ 60 s |
  | 1,000 mixed small files (avg. 200 KB), `--jobs 4` | ≤ 10 min |
  | AI call (added time) | ≤ 30 s typical, 60 s timeout |
  | Peak memory (a single 100 MB file) | ≤ 1.5 GB RSS |

- **NFR-09 Scaling.** File-level parallelism (`--jobs`, process-based) is supported in directory scans. Within a single file, checks may run sequentially (MVP).

### 5.3 Extensibility

- **NFR-10 Cost of adding a check.** Adding a new check must need only **a single Python module + a test fixture**. The core pipeline, registry, report or score code does not change. A check implements the `BaseCheck` interface (`metadata`, `run(ctx) -> list[Finding]`). Packs live under `malscope/checks/<type>/`. Third-party packages MAY add checks via the `malscope.checks` entry-point group.
- **NFR-11 Other extension points.** Type-detection signatures (a data table), extractors (`BaseExtractor`), report formats (`BaseReporter`) and AI providers (`ScoringProvider`) use the same registry pattern.
- **NFR-12 Developer documentation.** A "how to write a new check" guide, a template module and check-writing rules (severity table FR-26, evidence rules, test requirement) are in the repository.

### 5.4 Explainability and code quality

- **NFR-13 Explainability.**
  - Every finding must be traceable through its check ID, evidence and location. "Why is this finding here?" must be answerable from the report alone.
  - The deterministic score is broken down by category: which finding brought how many points, which cap applied.
  - The AI rationale must reference finding IDs (FR-33 validates this).
  - The `malscope checks show ID` command shows the check's description, CL reference, severity logic and points.
  - The report lists "what was not done" explicitly (skipped/errored checks, coverage gaps, limits).
- **NFR-14 Clean code.** Type hints are mandatory (`mypy --strict` passes on the core). `ruff` (lint + format) is used. Docstrings are mandatory on public classes and functions (Google style). Functions have a single responsibility; cyclomatic complexity ≤ 10 (ruff `C901`). Data models are defined as `dataclass` (frozen) or with Pydantic. Architecture decisions are kept as ADRs under `docs/design/`.

### 5.5 Testing

- **NFR-15 Test coverage and types.**
  - Line coverage: ≥ 85% overall; ≥ 95% for the core (registry, engine, counting, scoring, redaction, limits).
  - **At least one positive and one negative fixture per check** is mandatory (verified automatically in CI: a check without fixtures breaks the build).
  - Fixtures are **synthetic and harmless**: artificial files produced during the test or committed to the repository that carry no malicious capability (e.g. a macro with AutoOpen that only calls `MsgBox`, the EICAR test string). **There is no real, working malware in the repository.** Tests with real samples are done outside the repository, in an isolated environment and with a separate corpus.
  - Security tests: zip bomb (synthetic, 42.zip-like), 20-level nested archive, path traversal entries, a symlink entry, circular references, corrupt PE/OLE/PDF headers, an XXE payload, prompt-injection text.
  - `hypothesis`-based fuzz tests for parsers (short in CI, long in a nightly job).
  - Determinism test (FR-21), counting-invariant test (FR-19) and offline socket test (NFR-02).
  - The whole test suite also runs in an environment **without** the optional dependencies (CI matrix).

### 5.6 Dependency policy and platform

- **NFR-16 Python version.** Python **3.11+** is supported; 3.11, 3.12 and 3.13 are tested in CI. The development environment is 3.13.
- **NFR-17 Core and optional dependencies.**
  - The core installation contains only pure-Python, lightweight and maintained packages (proposal: `pefile`, `olefile`, `pyyaml`, `defusedxml`, `pydantic`, `rich` / `click` or `typer`). The core must be installable without a C compiler.
  - Optional extras (`pip install malscope[full]` or individually): `oletools`, `yara-python`, `py7zr`, `rarfile`, `pycdlib`, `pyelftools`, `dnfile`, `ppdeep`/`ssdeep`, `py-tlsh`, `lief`, `anthropic`.
  - **Graceful degradation:** if an optional dependency is missing, the checks that depend on it become `skipped:missing_dependency` and the report states which package is missing. The application does not crash and the exit code does not change. The `malscope version` command shows the status of every extra.
  - Adding a new dependency requires an ADR. The rationale, licence (a GPL dependency cannot be in the core), maintenance status and security history are written down.
- **NFR-18 Platform.** Linux (primary, REMnux-compatible) and macOS are supported. It SHOULD work on Windows, but there is no official support in the MVP (§9 S-07).

---

## 6. Acceptance Criteria (AC)

Each AC is verified by an automated test or a defined manual procedure. "Fixture" refers to synthetic test files.

| ID | Criterion | Related FR/NFR |
|---|---|---|
| AC-01 | `malscope scan <file>` and `malscope scan <dir>` work; all regular files in the directory are reported; symlinks are not followed. | FR-01, FR-05 |
| AC-02 | When a file with an `MZ` header is given the names `.pdf`, `.jpg` and no extension, the real type is `pe` in all three; an extension-mismatch finding (`high`) is produced for `.pdf` and `.jpg`. With no extension there is no claimed type, so GEN-001 is `passed` (catalog 8.1; QA BUG-09 lead decision). There is no catalog check for an "executable content, no extension" info/low note; deferred. | FR-02, FR-06 |
| AC-03 | One fixture per magic in CL §3.3.1 maps to the right type; one fixture per ZIP subtype in CL §3.3.2 maps to the right subtype. The `CA FE BA BE` fixtures (fat Mach-O and Java class) are told apart correctly. | FR-06, FR-07 |
| AC-04 | For the `ZIP > ISO > LNK` and `ZIP > DOCX > (OLE vbaProject)` fixtures the artifact tree is produced at the right depth; parent SHA256, location and method are filled in on every node. | FR-11, FR-12 |
| AC-05 | The sample's SHA256, mtime and directory content do not change before and after the analysis; no temporary directory remains after the analysis. | FR-03, FR-15 |
| AC-06 | Every `(check, artifact)` pair gets exactly one status, and `passed + hit + not_applicable + skipped + error = registered_checks × artifacts` holds on all test fixtures. | FR-18, FR-19 |
| AC-07 | The "N checks" in the console summary equals `passed + hit` in the JSON. A YARA rule file (50 rules) counts as one check and `yara_rules_evaluated = 50`. | FR-19 |
| AC-08 | When a check raises an exception (injected for the test), the other checks keep running, that pair gets `error` status and the exit code stays 0. | FR-20, FR-43 |
| AC-09 | All tests pass in an environment without `yara-python` and `oletools`; dependent checks become `skipped:missing_dependency` and the report contains the missing package name. | NFR-17 |
| AC-10 | Every finding has the mandatory fields in FR-25 (JSON Schema validation). `severity` is only one of the five values. | FR-25 |
| AC-11 | The same fixture is scanned twice with `--no-ai`; the JSON outputs are byte-identical apart from time/duration fields. | FR-21 |
| AC-12 | The deterministic score equals the expected value in 10 hand-calculated scenarios derived from CL §11.3 (including category caps). In the scenario with a `critical` finding the score is ≥ 70. | FR-29, FR-30 |
| AC-13 | When the mock AI provider returns (a) a valid response, (b) an off-schema response, (c) an out-of-range score, (d) an unknown finding ID, (e) a timeout: for (a) the final score = the AI score; for (b)-(e) a single retry is made, then it falls back to the deterministic score and `ai_status` gets the right value. The exit code stays 0. | FR-32..FR-35 |
| AC-14 | With a `critical` finding, if the mock AI returns 10 the final score is 70, `clamped: true` and the source is written as `ai_clamped`. | FR-34 |
| AC-15 | The payload sent to the AI (captured with the mock) does not contain the sample's raw bytes (e.g. a random 64-byte slice is searched for in the payload and not found), is ≤ 32 KB, and contains these values masked: an e-mail embedded in the fixture, `C:\Users\jane.doe\`, `10.1.2.3` and the organisation keyword from the configuration. | NFR-04 |
| AC-16 | In `--offline` mode no socket is opened during the scan (socket creation is patched and monitored during the test). | NFR-02 |
| AC-17 | A synthetic zip bomb (≥ 1 GB unpacked size) is processed within 10 s using less than 500 MB of memory; a zip bomb finding is produced and no large data is written to disk. | NFR-03 |
| AC-18 | When an archive containing `../../etc/passwd`, `/abs/path`, `C:\x` and symlink entries is processed, no file is created outside the working directory and an `ARCHIVE.ENTRY.PATH_TRAVERSAL` finding is produced. | NFR-03, FR-15 |
| AC-19 | The 20-level nested archive fixture stops at depth 8 and `limit_reached` is reported. A self-containing (circular) archive does not enter an infinite loop. | NFR-03, FR-13 |
| AC-20 | Corrupt PE/OLE/PDF fixtures and 10,000 hypothesis fuzz inputs do not crash the process; dependent checks become `skipped:parse_failed` and a "corrupt file" finding is produced. | FR-22, NFR-15 |
| AC-21 | The HTML report of a fixture containing `<script>alert(1)</script>` and an ANSI escape sequence runs no script (it is escaped) and the console output contains no raw escape sequence. | NFR-06 |
| AC-22 | A new check is registered by adding only one module under `checks/` and a fixture under `tests/fixtures/`, without changing core files; it appears in the `checks list` output and runs in a scan (verified by the code review checklist + an example PR). | FR-17, NFR-10 |
| AC-23 | The catalog has ≥ 120 checks. Every check has a positive and a negative fixture, a CL reference and a docstring (a CI script verifies). | FR-24, NFR-15 |
| AC-24 | The code base contains no forbidden calls (`eval`, `exec`, `subprocess`, `os.system`, `pickle.load`); Bandit and the custom rule are green in CI. | NFR-01 |
| AC-25 | With `--fail-on high`, a fixture with a high finding returns exit 10 and a fixture with only medium findings returns exit 0. An invalid config returns exit 2. | FR-43, FR-47 |
| AC-26 | The performance targets in the NFR-08 table are met on the reference machine in the benchmark job. | NFR-08 |
| AC-27 | The API key does not appear in logs, reports or the `config show` output (the test searches all outputs for the key value). | FR-46 |
| AC-28 | The word "clean" does not appear in the report of a fixture with no findings; the statement "no malicious evidence found within the static scope" and the coverage are shown. | FR-31 |
| AC-29 | The CI matrix is green on Python 3.11, 3.12 and 3.13, and with the minimal (core only) and full dependency sets. Core line coverage ≥ 95%, overall coverage ≥ 85%. | NFR-15, NFR-16 |

---

## 7. Example Output (console summary draft)

```
malscope 0.1.0 · catalog 2026.10 · run 7f3c…  (static analysis only; the sample was not executed)

Target     : invoice_2026.zip
SHA256     : 9f3e5c…a41b
Real type  : zip (claimed: .zip)          Size: 1.8 MB
Artifacts  : 6  (depth 4)
  invoice_2026.zip
  └─ Invoice.iso                        [iso9660]
     ├─ Invoice.pdf.lnk                 [lnk]
     │  └─ <embedded cmd args>          [ps1, base64 decode]
     │     └─ <decoded blob @0x0>       [pe/.net]
     └─ readme.txt                      [text]

Checks     : 1043 evaluated  (passed 1031 · hit 12)
             not_applicable 2,911 · skipped 18 (missing_dependency 14: yara-python · timeout 0 · parse_failed 4) · error 0
             Coverage: 98.3%

Findings   : 12  →  critical 2 · high 3 · medium 4 · low 2 · info 1

  ID      SEV       ARTIFACT              FINDING
  F-0001  CRITICAL  …/<decoded blob>      Decoded PowerShell download+execute chain (IEX + DownloadString)
  F-0002  CRITICAL  …/<decoded blob>      .NET loader: VirtualAlloc + CreateThread + embedded encrypted payload
  F-0003  HIGH      Invoice.pdf.lnk       LNK target is powershell.exe, hidden window, encoded argument (-w hidden -enc)
  F-0004  HIGH      Invoice.pdf.lnk       Double extension + PDF icon imitation
  F-0005  HIGH      Invoice.iso           Executable shortcut inside an ISO container (MOTW bypass, T1553.005)
  F-0006  MEDIUM    …/<decoded blob>      High-entropy resource (7.91) + small stub
  …     (full list: malscope-reports/9f3e5c….md)

Score      : AI 87/100 (confidence: high)  ·  deterministic 82/100  ·  FINAL 87/100  [source: ai]
Verdict    : MALICIOUS (Critical)
Rationale  : The ISO→LNK→PowerShell delivery chain (F-0003, F-0005) and the decoded download+execute
             (F-0001) show malicious intent directly; the .NET loader (F-0002) carries a second-stage loading capability.
Actions    : Start the IR procedure; block the IOCs (3 URLs, 1 domain); hand the decoded PE over
             to RE (the JSON report contains the CL §12.2 package).

Summary: 1043 checks, 12 findings (2 critical, 3 high, 4 medium, 2 low, 1 info), AI score 87/100.
Reports: malscope-reports/9f3e5c….json · .md · .html          Time: 4.2 s (AI: 2.9 s)
```

When the AI is not used, the score line looks like this:
`Score : deterministic 82/100 · FINAL 82/100 [source: deterministic_fallback — AI disabled (--offline)]`

---

## 8. Phases and Roadmap

| Phase | Content | Exit criterion |
|---|---|---|
| **Phase 0: Foundation** (≈ 2 weeks) | Data models (Artifact, CheckResult, Finding, Report), registry, pipeline skeleton, type detection, hashing, CLI skeleton, JSON output, limit infrastructure, CI (ruff, mypy, pytest, Bandit), "how to write a check" guide | 10 generic checks work end to end; AC-05, 06, 08, 11, 24 green |
| **Phase 1: MVP** (≈ 6-8 weeks) | All of the §2.1 scope: extractors, ≥ 120 checks, deterministic score, AI score + fallback + redaction, console/MD/HTML reports, configuration, logging, security tests, benchmark | AC-01..AC-29 green; the malware analyst's manual review completed on a 30-sample **internal validation corpus** (isolated environment) |
| **Phase 2: Depth** | Mach-O, APK/DEX, JAR, MSI, OneNote, CHM, MSIX, EML/MSG packs; optional **hash-only** TI lookup (off by default, CL OP-1); STIX 2.1 / MISP export; score calibration (weight tuning with a labelled corpus); per-check FP rate measurement; integrating the capa rule set (as a library) | Calibration report; type coverage ≥ 80% of CL §4 |
| **Phase 3: Expansion** | An isolated [E] emulation module (separate process/container, network off, separate security review); unpacking helpers; config extractor plugins; REST API / service mode; web UI; a local LLM provider | A separate PRD |

---

## 9. Risks and Open Questions

### 9.1 Risks

| ID | Risk | Impact | Likelihood | Mitigation |
|---|---|---|---|---|
| R-01 | Parser vulnerabilities (DoS or memory exhaustion in pefile/olefile/the PDF parser) | High | Medium | Limits (NFR-03), fuzz tests, process-level timeouts, `pip-audit`, isolating parsing in a child process in Phase 2 |
| R-02 | The AI score being inconsistent or manipulable (prompt injection, model changes) | High | Medium | Temperature 0, a fixed prompt version, schema validation, the score floor (FR-34), the divergence warning, always showing the deterministic score |
| R-03 | Sensitive data leaking to the AI | High | Low-Medium | The file is not sent, redaction on by default, payload hash and debug dump, `--offline`, an organisation keyword list |
| R-04 | The check count being perceived as an "inflated metric" | Medium | Medium | A clear definition (FR-19), counting rules, always showing the status breakdown and coverage together |
| R-05 | High false positives (e.g. packer/entropy findings on legitimate installers) | Medium | High | The severity table (FR-26), the capped score, FP measurement with a benign corpus in Phase 2, allowlists |
| R-06 | The user reading a low score as "clean" | High | Medium | The word "clean" forbidden (FR-31), coverage and visibility warnings, an `inconclusive` suggestion for packed/encrypted samples |
| R-07 | A missing optional dependency going unnoticed | Medium | Medium | Skip reasons, a console warning, `malscope version` |
| R-08 | Test fixtures accidentally containing real malware or being deleted by AV | Medium | Medium | Fixtures are generated in code, review requirement, the real corpus stays outside the repository |
| R-09 | Scope creep (dynamic/emulation requests) | Medium | High | The out-of-scope list in this PRD; a separate PRD for Phase 3 |

### 9.2 Open questions and proposed default decisions

| ID | Question | PM proposal (default decision) |
|---|---|---|
| S-01 | Should the AI be on by default? | **On, but conditional:** it runs if an API key is defined; otherwise it falls back with a warning, not silently. The user's main request is the AI score. Privacy is protected by redaction (NFR-04) and `--offline`. |
| S-02 | Which AI provider and model? | The Anthropic API (Claude, a current Sonnet-class model for the cost/latency balance) in the MVP, temperature 0. Thanks to the provider abstraction (FR-36), moving to a local model is possible in Phase 3. The model name is in the configuration. |
| S-03 | Should external CLI tools (`7z`, `capa`, `diec`, the `yara` binary) be used? | **Not in the MVP.** Python libraries only. Rationale: portability, determinism and keeping the "no subprocess" security rule (NFR-01) simple. capa will be evaluated as a library in Phase 2. |
| S-04 | Should every YARA rule count separately in the check count? | **No.** Rule file = 1 check; the rule count goes in a separate field (FR-19). The metric's credibility matters more than a big number. |
| S-05 | Should the final score be the AI score, the deterministic score or a weighted average of the two? | The **AI score**, as the user requested, with the floor guard and the divergence warning. Both scores are always visible in the report. An average was not chosen because it hurts explainability. |
| S-06 | Should children be written to disk? | Not by default (memory); large children are written to a temporary directory under their SHA256 name and deleted. They are kept only with `--keep-extracted` (FR-15). |
| S-07 | Will Windows be officially supported? | **Not** in the MVP (Linux primary, macOS supported). CL also recommends parsing Windows samples on Linux (CL §1.2). Running on Windows remains "best effort". |
| S-08 | Where will the score weights come from? | The MVP uses the example values in CL §11.3, and they are configurable. In Phase 2 the malware analyst calibrates with a labelled corpus. The "uncalibrated weights" note stays in the report until Phase 2. |
| S-09 | Should TI lookup by hash (VT, MalwareBazaar) be in the MVP? | **No**, it is deferred to Phase 2 and will be off by default. The MVP must stay purely static and able to run offline. |
| S-10 | Should a list of archive passwords be tried? | Yes; a short, configurable list is used (FR-14). No brute force. |
| S-11 | Should findings be in Turkish or English? | Check IDs, JSON keys and enums are **English** (machine-readable, stable). Title/description/recommendation texts are written in **English**. The CLI output and all documentation are **English** as well. |
| S-12 | Licence? | Apache-2.0 is recommended. GPL dependencies may be added only as optional extras (NFR-17). Legal confirmation is needed. |
| S-13 | Should the IOCs in the report be sent to the AI? | Yes, but defanged, with query strings removed and internal addresses masked (NFR-04). External IOCs are a meaningful signal for the score. |
| S-14 | Will there be a separate AI call for each file in a directory scan? | Yes, one call per root file. With `--ai-min-severity` (default `low`), the AI call is skipped for files with no findings or only info findings; this keeps cost under control. The deterministic score is used for these files and the source is reported. |
