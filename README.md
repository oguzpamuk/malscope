# 🔬 malscope — Static Malware Analysis Pipeline

**Explainable, pipeline-based static malware analysis for any file type — it never runs the sample. Every finding comes with a severity, evidence and a reason, and the whole picture is scored by both a transparent rule engine and an AI analyst.**

![Python](https://img.shields.io/badge/python-3.11%2B-blue)
![Checks](https://img.shields.io/badge/checks-195-orange)
![Dependencies](https://img.shields.io/badge/core%20deps-stdlib%20only-brightgreen)
![Tests](https://img.shields.io/badge/tests-1%2C886%20passing-success)
![Platform](https://img.shields.io/badge/platform-Linux%20%7C%20macOS%20%7C%20WSL-lightgrey)
![License](https://img.shields.io/badge/license-Apache%202.0-blue)

Give it any file — `.exe`, `.docm`, `.iso`, `.lnk`, `.pdf`, `.ps1`, an archive, or a blob with no extension at all — and get back: **how many checks were run**, **every finding with its severity**, a **deterministic 0–100 risk score** whose every point is explained, and an **AI 0–100 score** with verdict, confidence and rationale.

```
241 checks run (not applicable 539, skipped 0, error 0) · 13 findings (critical 1, high 3, medium 4,
low 2, info 3) · AI score 71/100 (malicious, moderate) · deterministic score 71/100 · final score 71/100
```

![malscope scanning a macro document](docs/screenshots/scan-malicious.png)

---

## 🏗 Architecture

```
                                any file / directory
                                         │
                                         ▼
                              ┌─────────────────────┐
                              │  1. Intake & hash   │  MD5 / SHA1 / SHA256 · imphash
                              │                     │  Zone.Identifier · symlink/FIFO guard
                              └──────────┬──────────┘
                                         ▼
                              ┌─────────────────────┐
                              │  2. Real-type       │  magic bytes (disk order) · ZIP/OLE/XML
                              │     detection       │  sub-types · polyglots · script scoring
                              └──────────┬──────────┘  → extension is never trusted
                                         ▼
 ╔═══════════════════════════════  isolated worker process  ═════════════════════════════════╗
 ║                            (spawned · no network · no API key · time & memory limits)     ║
 ║                            ┌─────────────────────┐                                        ║
 ║                            │  3. Analyzers       │  stdlib parsers: PE/.NET · ELF ·       ║
 ║                            │     (parse once)    │  OLE/CFB+VBA · OOXML · RTF · PDF ·     ║
 ║                            └──────────┬──────────┘  LNK · ZIP/TAR/GZIP/ISO · HTML/SVG     ║
 ║                                       ▼                                                   ║
 ║                            ┌─────────────────────┐  archive members · OLE streams · VBA   ║
 ║          ┌───────────────▶ │  4. Extractors      │  · PDF embedded files · RTF objects ·  ║
 ║          │  every child is │     (in memory)     │  PE overlay/resources · LNK cmdline ·  ║
 ║          │  a new artifact └──────────┬──────────┘  HTML scripts · base64/hex blobs       ║
 ║          └────────────────────────────┤  bomb / traversal / depth / size limits           ║
 ║                                       ▼                                                   ║
 ║                            ┌─────────────────────┐  195 checks · 14 families              ║
 ║                            │  5. Check engine    │  passed / hit / not_applicable /       ║
 ║                            │                     │  skipped / error  — every one counted  ║
 ║                            └──────────┬──────────┘                                        ║
 ╚═══════════════════════════════════════╪═══════════════════════════════════════════════════╝
                                         ▼  JSON IPC (no pickle), strictly validated
                              ┌─────────────────────┐
                              │  6. Aggregate       │  one observation = one finding
                              │                     │  (dedup · suppression · member echo)
                              └──────────┬──────────┘
                                         ▼
                              ┌─────────────────────┐
                              │  7. Correlation     │  11 chain rules: macro→cmd→download,
                              │     (CMB)           │  ISO→LNK→LOLBin, PDF→launch→exe …
                              └──────────┬──────────┘
                                         ▼
                              ┌─────────────────────┐
                              │  8. Deterministic   │  RULE-BASED 0–100: per-finding points,
                              │     score           │  category caps, severity floors
                              └──────────┬──────────┘
                                         ▼  (optional, on by default when a key is set)
                              ┌─────────────────────┐
                              │  9. ◊ AI score      │  masked finding summary → Claude →
                              │                     │  score · verdict · confidence · why
                              └──────────┬──────────┘  (never the file itself)
                                         ▼
                              ┌─────────────────────┐
                              │ 10. Reports         │  console · JSON (schema) · Markdown ·
                              │                     │  single-file HTML
                              └─────────────────────┘
```

Every stage is **fail-soft and visible**: a missing optional package, a parser timeout or an AI outage never silently produces a "clean" result — the check is counted as `skipped` / `error`, the report says why, and `analysis_incomplete` is set.

| What | How malscope handles it |
|---|---|
| Executing the sample | **Never.** No `eval`, `pickle`, `subprocess`, `extractall` — enforced by `tools/seclint.py` in CI |
| Nested content | Extracted **in memory**, analysed recursively, shown as an artifact tree (`ISO → LNK → cmdline`) |
| Parser crashes / DoS | Spawned worker, per-artifact watchdog, hard kill, memory limits; exhaustion becomes a counted finding |
| AI privacy | Only a ≤ 32 KB **masked summary** of findings is sent (PII, secrets, internal IPs redacted, IOCs defanged) |
| Prompt injection | Evidence is passed as tagged untrusted data; injection text is detected and the AI cannot score below the rule engine |

---

## 📦 Check families

| Family | Applies to | Checks | Examples |
|---|---|---|---|
| `GEN` | every file | 22 | extension ≠ real type, double extension, RTLO/invisible chars, polyglot, embedded/XOR-hidden PE, binary padding, YARA |
| `STR` | every file (text view) | 26 | IOCs, bot-token/webhook exfil, shadow-copy deletion, security-product tampering, offensive-framework artefacts, **prompt injection aimed at AI** |
| `PE` | EXE/DLL/SYS | 34 | packers, RWX sections, injection / shellcode-loader / AMSI-ETW-patch API sets, TLS callbacks, spoofed VersionInfo, data after signature, ransomware profile |
| `NET` | .NET assemblies | 7 | obfuscators, reflective `Assembly.Load`, RAT/stealer family names, embedded SMTP/FTP credentials & webhooks |
| `ELF` | Linux binaries | 7 | RWX segments, UPX, `LD_PRELOAD` rootkits, botnet/miner/ESXi strings, reverse shells |
| `OFF` | Word/Excel/PowerPoint (OLE & OOXML) | 18 | auto-exec VBA, Shell/download macros, XLM sheets, remote template, Follina-style external rels, DDE, Equation Editor |
| `RTF` | RTF | 4 | embedded OLE, OLE2Link/URL moniker, remote template, structure obfuscation |
| `PDF` | PDF | 11 | JavaScript, `/OpenAction`, `/Launch`, embedded files, heap-spray patterns, filter-chain hiding |
| `LNK` | shortcuts | 8 | LOLBin targets, argument whitespace padding (CVE-2025-9491), hidden window, remote icon, appended payload |
| `SCR` | PS1/VBS/JS/BAT/HTA/WSF/Python/Shell | 23 | `-EncodedCommand`, download-and-execute, AMSI bypass, in-memory shellcode, persistence, credential harvesting |
| `ARC` | ZIP/TAR/GZIP/ISO/7z/RAR | 11 | path traversal, WinRAR CVE-2023-38831 class, zip bombs, hidden file next to a shortcut, ZIP structure anomalies |
| `HTM` | HTML/SVG | 9 | HTML smuggling, ClickFix clipboard commands, credential forms, SVG active content |
| `WIN` | `.url` `.library-ms` `.scf` `.msc` | 4 | remote UNC/WebDAV (NTLM leak, CVE-2025-24054), GrimResource MSC |
| `CMB` | correlation over all findings | 11 | macro→command→download, ISO→LNK→LOLBin, document-looking executable, stealer & ransomware profiles |

`malscope checks list` prints all of them; `malscope checks show <ID>` explains one — what it detects, why it matters, its severity rationale and its false-positive note.

---

## 🚀 Quick start

```bash
git clone https://github.com/oguzpamuk/malscope.git
cd malscope
python3 -m venv .venv && source .venv/bin/activate
pip install -e .                 # core: standard library only
pip install -e ".[full]"         # optional: pefile, oletools, dnfile, LnkParse3, yara-python, anthropic, defusedxml
```

> Offline / air-gapped analysis VM? `pip install --no-build-isolation -e .` needs no network, or skip installing entirely: `PYTHONPATH=src python3 -P -m malscope ...`

```bash
# Scan a file: console summary + JSON report in ./malscope-reports/
malscope scan suspicious.docm

# All report formats
malscope scan invoice.iso --json report.json --md report.md --html report.html

# A whole directory, 4 files in parallel
malscope scan ./samples --jobs 4

# Rule engine only (nothing leaves the machine)
malscope scan sample.bin --no-ai          # or --offline, or --tlp red

# CI / mail-gateway gate: exit 10 if any finding is high or worse
malscope scan attachment.zip --fail-on high

# Your own YARA rules (needs yara-python)
malscope scan sample.exe --yara-rules ./rules

# Explore the checks
malscope checks list
malscope checks show OFF-002
malscope config show
```

Enable the AI score by putting your Anthropic API key in an environment variable — **never** in the config file (malscope refuses to start if it finds one there):

```bash
export MALSCOPE_AI_API_KEY="sk-ant-..."
malscope scan suspicious.docm
```

Without a key the scan still runs and the final score is the deterministic one; the report states why.

**Requirements:** Python 3.11+, Linux or macOS (on Windows, use WSL). Run as a normal user, not root.

---

## 📊 Example output

Inert test sample: an ISO containing a visible `INVOICE.LNK` and a hidden DLL (`docs/examples/`):

```
Target     : invoice_iso_loader.iso
Real type  : iso (claimed: .iso)   Size: 46.0 KB

Summary    : 241 checks run (not applicable 539, skipped 0, error 0) · 13 findings (critical 1,
             high 3, medium 4, low 2, info 3) · AI score 71/100 (malicious, moderate) · deterministic score 71/100

Artifacts  : 4  (depth 2)
  invoice_iso_loader.iso  [iso]
  ├─ DATA.DLL  [pe_dll]
  └─ INVOICE.LNK  [lnk]
     └─ lnk.cmdline  [cmdline]

Checks     : 241 evaluated  (passed 225 · hit 16)
             not applicable 539 · skipped 0 · error 0

  ID      SEV       CHECK    ARTIFACT                    FINDING
  F-0004  CRITICAL CMB-003  invoice_iso_loader.iso      Container -> LNK -> LOLBin chain
  F-0001  HIGH     ARC-003  invoice_iso_loader.iso      Executable content inside archive/disk image
  F-0002  HIGH     ARC-006  invoice_iso_loader.iso      Hidden file next to a visible shortcut/executable
  F-0010  HIGH     LNK-001  INVOICE.LNK                 Shortcut target is a LOLBin or script interpreter
  F-0006  MEDIUM   PE-019   DATA.DLL                    Suspicious export names
  F-0011  MEDIUM   LNK-003  INVOICE.LNK                 Shortcut runs with a hidden/minimised window
  …

Verdict    : MALICIOUS · risk critical · confidence moderate
```

A check is counted once **per artifact it applies to**, so nested files raise the total.

### 📄 HTML report

A single self-contained file (no scripts, strict CSP, everything escaped) with the artifact tree, the findings table, and for every finding: description, recommendation, ATT&CK techniques, **severity rationale, false-positive note, score contribution** and the evidence chain.

| Summary | Finding detail |
|---|---|
| ![HTML report summary](docs/screenshots/html-report-summary.png) | ![HTML report finding](docs/screenshots/html-report-finding.png) |

Full examples: [`example_report.html`](docs/examples/example_report.html) · [`example_report.md`](docs/examples/example_report.md) · [`example_report.json`](docs/examples/example_report.json). The JSON schema is in [`docs/schema/`](docs/schema/).

<details>
<summary>More screenshots</summary>

| Clean file | Check catalogue | Check detail |
|---|---|---|
| ![Benign scan](docs/screenshots/scan-benign.png) | ![checks list](docs/screenshots/checks-list.png) | ![checks show](docs/screenshots/check-detail.png) |

The AI rationale in these screenshots comes from the built-in `mock` provider (used in tests); with a real API key it is written by the model.

</details>

---

## ⚖️ Scoring model

### Deterministic score (always computed)

Each finding contributes points; every contribution is listed in the report (`Score contribution: 20 = 20 (rule_ref) x 1 (static-structure)`).

| Step | Rule |
|---|---|
| Base points | Per check (`weights.toml` rule), else by severity: critical 25 · high 15 · medium 8 · low 3 · info 0 |
| Severity cap | medium ≤ 10, low ≤ 5 points |
| Evidence factor | `static-code` / `static-structure` / `decoded-string` × 1.0 · `static-string` × 0.7 · `inferred` × 0.5 |
| De-duplication | One capability counted once (`dedup_key`); the highest severity wins |
| Category caps | delivery 0–30 · structure 0–30 · capability 0–50 · signature −20…+20 · meta 0–15 |
| Floors | any **critical** finding → score ≥ 70 · any **high** finding → score ≥ 20 |

**Verdict bands:** `≥ 70` malicious · `≥ 20` suspicious · otherwise likely benign. Incomplete analysis (encrypted file, parser killed, limit reached) never reports "benign" — it becomes `inconclusive`.

> Weights are example values (`det-v1.1.0`, `calibrated = false`). On the built-in synthetic calibration set, 12 of 13 clean files score ≤ 10 and 9 of 10 malicious chains score ≥ 70; calibrate against your own labelled corpus before automating decisions.

### AI score (optional)

| Rule | Effect |
|---|---|
| Input | Masked summary only: file metadata, check statistics, findings (ID, severity, ≤ 256 chars of evidence, ATT&CK). **Never the file.** |
| Output | Strict JSON schema: `score` 0–100, `verdict`, `confidence` (high/moderate/low), `rationale`, `key_findings`, `recommended_actions`, `limitations` |
| Critical floor | A counted critical finding keeps the final score ≥ 70, whatever the model says |
| Injection guard | If the sample contains text aimed at the AI (`STR-007`), the AI score cannot go below the deterministic score |
| Divergence | AI vs. deterministic difference > 30 points is flagged in the report |
| Failure | Timeout, invalid JSON, no key, `--no-ai`, `--tlp red` → final score = deterministic score, with the reason |

### Exit codes (automation-friendly)

| Code | Meaning |
|---|---|
| `0` | scan completed |
| `1` | internal error |
| `2` | usage / configuration error (e.g. API key found in config, no scannable target) |
| `3` | at least one target could not be analysed |
| `10` | `--fail-on` threshold reached |
| `130` | cancelled (Ctrl-C) |

```bash
for f in quarantine/*; do
  malscope scan "$f" --quiet --fail-on high --json "reports/$(basename "$f").json" || echo "⚠️  FLAG: $f"
done
```

---

## 🤖 AI stage & privacy

- **Provider:** Anthropic Claude via the Messages API (uses the `anthropic` SDK if installed, otherwise plain HTTPS from the standard library). Model, timeout and retries are configurable (`[ai]` in the config).
- **Key:** `MALSCOPE_AI_API_KEY` only. `ANTHROPIC_API_KEY` is used only if you opt in with `ai.allow_anthropic_env_key = true`, so a key that happens to be in your shell is not consent to send data.
- **What is masked before sending:** e-mail addresses, user names and home paths, internal IPs/hostnames, organisation keywords, URL query strings, secrets (`password=`, tokens, JWTs, PEM keys, AWS keys), Turkish ID numbers, IBANs, card numbers. If masking fails, nothing is sent.
- **TLP:** `--tlp red` disables the AI entirely; `amber+strict` and `red` also stop hashes from being sent.
- **See it yourself:** `--debug-ai-payload payload.json` writes the exact masked payload to a private file.

Details: [`docs/user/ai-and-privacy.md`](docs/user/ai-and-privacy.md) · design: [`docs/design/03_AI_SCORING.md`](docs/design/03_AI_SCORING.md).

---

## 📝 Logging & configuration

```bash
malscope scan sample.bin -v                    # INFO
malscope scan sample.bin -vv --log-format json # DEBUG, JSON lines on stderr (SIEM-ready)
malscope config show                           # effective config and where each value came from
malscope scan sample.bin -c my.toml            # TOML config (limits, checks, AI, report, IOC, paths)
```

| Environment variable | Purpose |
|---|---|
| `MALSCOPE_AI_API_KEY` | Anthropic API key for the AI score |
| `MALSCOPE_CONFIG` | Default config file |
| `MALSCOPE_OFFLINE` | Disable all network access |
| `MALSCOPE_NO_AI` | Disable the AI score |
| `MALSCOPE_LOG_FORMAT` | `text` or `json` |

All config keys with defaults: [`docs/user/cli-reference.md`](docs/user/cli-reference.md) (generated from `src/malscope/config/defaults.toml`).

---

## 🛡 Safety model

malscope reads bytes; it does not run them. Parsing happens in a **spawned worker process** with a minimal environment (no API key, no proxy credentials), a socket guard, resource limits and a watchdog that hard-kills a stuck parser. Archives and disk images are **never extracted to disk**; member names are never used as paths. Limits (depth 8, child count, total bytes, compression ratio, per-artifact timeout) are enforced while decompressing.

Still, you are handling malware: run malscope as an unprivileged user, keep samples in password-protected archives, and use an analysis VM for targeted or unknown samples. Threat model: [`docs/design/04_SECURITY.md`](docs/design/04_SECURITY.md) · reporting vulnerabilities: [`SECURITY.md`](SECURITY.md).

---

## 🧪 Quality gates

```bash
python -m pytest -q                       # 1,886 tests: unit, integration, security, QA, calibration, ReDoS
ruff check src tests tools && black --check src tests tools
mypy --strict src/malscope
python tools/seclint.py src               # forbidden-API scan (eval, pickle, subprocess, extractall …)
python tools/catalog_sync.py              # registered checks == catalogue
```

All test samples are generated in code by [`tests/fixtures/builders`](docs/dev/fixture-builders.md) — inert files with marker strings, `.invalid` domains and documentation IP ranges. **The repository contains no real malware.**

---

## 📁 Repository layout

```
.
├── README.md · CHANGELOG.md · CONTRIBUTING.md · SECURITY.md · LICENSE · NOTICE
├── pyproject.toml                  # stdlib-only core; extras: pe, office, dotnet, lnk, yara, ai, xml, full, dev
├── .github/                        # CI (lint · mypy · seclint · tests on 3.11–3.13), issue & PR templates
├── src/malscope/
│   ├── cli/                        # scan · checks · config · version
│   ├── pipeline/                   # intake, walker, engine, aggregate, correlate, orchestrator
│   ├── worker/                     # isolated worker process, supervisor, JSON IPC, network guard
│   ├── analyzers/                  # typedetect + stdlib parsers (PE, .NET, ELF, OLE/VBA, OOXML, RTF, PDF, LNK, archives, HTML)
│   ├── extractors/                 # in-memory child extraction with bomb/traversal limits
│   ├── checks/                     # 184 checks in 13 families (gen, str, pe, net, elf, off, rtf, pdf, lnk, scr, arc, htm, win)
│   ├── correlation/                # 11 chain rules (CMB)
│   ├── scoring/                    # deterministic scorer, weights.toml, AI providers, redaction, injection guard
│   ├── reporting/                  # console, JSON, Markdown, HTML
│   ├── safety/                     # bounded I/O, safe names/fs/XML, text sanitising, defang
│   ├── config/                     # defaults.toml + loader
│   └── core/                       # models, check registry, contracts
├── tests/                          # 1,886 tests; fixtures/builders generate harmless samples
├── tools/                          # seclint · catalog_sync · new_check · gen_config_doc
└── docs/
    ├── user/                       # install, quick start, CLI reference, reading reports, AI & privacy (TR)
    ├── dev/                        # writing a check / a parser, fixture builders (TR)
    ├── design/                     # PRD, check catalogue, AI scoring, security, architecture (TR)
    ├── review/                     # QA, security, analyst and code reviews + fix reports (TR)
    ├── reference/                  # static analysis checklist the catalogue is based on (TR)
    ├── examples/  schema/  screenshots/  security/
```

---

## 🛡 Disclaimer

Static analysis gives **decision-support indicators, not proof**. A low score means "no static evidence was found within the analysed scope", not "safe": packed, encrypted or staged payloads may hide behaviour that only dynamic analysis reveals. Scoring weights are example values and need calibration on your own data. Follow your organisation's incident-response procedures before acting on a verdict.

## 🤝 Contributing

Issues and PRs are welcome — especially new checks and false-positive / false-negative reports with a harmless reproduction. A new check is one module with a `@check(...)` decorator; it is discovered automatically. Read [`CONTRIBUTING.md`](CONTRIBUTING.md) first, and **never attach live malware** to an issue: share the SHA256 and the finding instead.

## 📄 License

[Apache 2.0](LICENSE)
