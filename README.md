# 🔬 malscope — Static Malware Analysis Pipeline

**Explainable, pipeline-based static malware analysis for any file type — it never runs the sample. Every finding comes with a severity, evidence and a reason, the whole picture is scored by both a transparent rule engine and an AI analyst, and the important IOCs are checked against threat intelligence.**

![Python](https://img.shields.io/badge/python-3.11%2B-blue)
![Checks](https://img.shields.io/badge/checks-196-orange)
![Dependencies](https://img.shields.io/badge/core%20deps-stdlib%20only-brightgreen)
![Tests](https://img.shields.io/badge/tests-1%2C978%20passing-success)
![Platform](https://img.shields.io/badge/platform-Linux%20%7C%20macOS%20%7C%20WSL-lightgrey)
![License](https://img.shields.io/badge/license-Apache%202.0-blue)

Give it any file — `.exe`, `.docm`, `.iso`, `.lnk`, `.pdf`, `.ps1`, an archive, or a blob with no extension at all — and get back: **how many checks were run**, **every finding with its severity**, a **deterministic 0–100 risk score** whose every point is explained, an **AI 0–100 score** with verdict, confidence and rationale, the extracted **IOCs** (URL, domain, IP, e-mail, hash, registry key, file path, mutex) and, with API keys, **threat-intelligence verdicts** for the important ones (VirusTotal, MalwareBazaar, URLhaus, ThreatFox, AbuseIPDB).

```
245 checks run (not applicable 539, skipped 0, error 0) · 13 findings (critical 1, high 3, medium 4,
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
 ║                            ┌─────────────────────┐  196 checks · 14 families              ║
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
                                         ▼  (optional, when a provider key is set)
                              ┌─────────────────────┐
                              │ 10. ◊ Threat intel  │  important IOCs only → VirusTotal ·
                              │                     │  MalwareBazaar · URLhaus · ThreatFox ·
                              └──────────┬──────────┘  AbuseIPDB (passive lookups, no upload)
                                         ▼
                              ┌─────────────────────┐
                              │ 11. Reports         │  console · JSON (schema) · Markdown ·
                              │                     │  single-file HTML
                              └─────────────────────┘
```

Every stage is **fail-soft and visible**: a missing optional package, a parser timeout or an AI outage never silently produces a "clean" result — the check is counted as `skipped` / `error`, the report says why, and `analysis_incomplete` is set.

| What | How malscope handles it |
|---|---|
| Executing the sample | **Never.** No `eval`, `pickle`, `subprocess`, `extractall` — enforced by `tools/seclint.py` (run it before every commit) |
| Nested content | Extracted **in memory**, analysed recursively, shown as an artifact tree (`ISO → LNK → cmdline`) |
| Parser crashes / DoS | Spawned worker, per-artifact watchdog, hard kill, memory limits; exhaustion becomes a counted finding |
| AI privacy | Only a ≤ 32 KB **masked summary** of findings is sent (PII, secrets, internal IPs redacted, IOCs defanged) |
| Prompt injection | Evidence is passed as tagged untrusted data; injection text is detected and the AI cannot score below the rule engine |
| Threat intelligence | Only **important** IOCs are looked up (the file's hash, embedded executables, network IOCs tied to a medium+ finding); nothing is uploaded; reserved, internal and allow-listed names are never sent |

---

## 📦 Check families

| Family | Applies to | Checks | Examples |
|---|---|---|---|
| `GEN` | every file | 22 | extension ≠ real type, double extension, RTLO/invisible chars, polyglot, embedded/XOR-hidden PE, binary padding, YARA |
| `STR` | every file (text view) | 27 | network & host IOCs (URL, domain, IP, e-mail, hash, registry key, file path, mutex), bot-token/webhook exfil, shadow-copy deletion, security-product tampering, offensive-framework artefacts, **prompt injection aimed at AI** |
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

# Nothing leaves the machine (no AI, no threat-intelligence lookups)
malscope scan sample.bin --offline        # or --tlp red

# Rule engine only, but keep the threat-intelligence lookups
malscope scan sample.bin --no-ai

# CI / mail-gateway gate: exit 10 if any finding is high or worse
malscope scan attachment.zip --fail-on high

# Your own YARA rules (needs yara-python)
malscope scan sample.exe --yara-rules ./rules

# Explore the checks
malscope checks list
malscope checks show OFF-002
malscope config show
```

Enable the AI score and the threat-intelligence lookups by saving your API keys once. The key is typed at a hidden prompt (never a command-line argument, so it is not in your shell history) and stored in the OS keychain:

```bash
malscope auth login                          # Anthropic key (AI score)
malscope auth login --provider virustotal    # VirusTotal (free public API: 4 lookups/minute)
malscope auth login --provider abusech       # MalwareBazaar + URLhaus + ThreatFox (one free key)
malscope auth login --provider abuseipdb     # AbuseIPDB
malscope auth status                         # where each key comes from (value masked: …1a2b)
malscope scan suspicious.docm                # --no-intel skips the lookups for one scan
```

Keys are **never** read from the config file (malscope refuses to start if it finds one there). Without a key the scan still runs and the final score is the deterministic one; the report states why. Each threat-intelligence provider is used only when its key is set. See [API keys](#-api-keys) for the storage options.

**Requirements:** Python 3.11+, Linux or macOS (on Windows, use WSL). Run as a normal user, not root.

---

## 📊 Example output

Inert test sample: an ISO containing a visible `INVOICE.LNK` and a hidden DLL (`docs/examples/`):

```
Target     : invoice_iso_loader.iso
Real type  : iso (claimed: .iso)   Size: 46.0 KB

Summary    : 245 checks run (not applicable 539, skipped 0, error 0) · 13 findings (critical 1,
             high 3, medium 4, low 2, info 3) · AI score 71/100 (malicious, moderate) · deterministic score 71/100

Artifacts  : 4  (depth 2)
  invoice_iso_loader.iso  [iso]
  ├─ DATA.DLL  [pe_dll]
  └─ INVOICE.LNK  [lnk]
     └─ lnk.cmdline  [cmdline]

Checks     : 245 evaluated  (passed 229 · hit 16)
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

Intel      : not used: no API key set (MALSCOPE_ABUSECH_API_KEY, MALSCOPE_ABUSEIPDB_API_KEY, MALSCOPE_VT_API_KEY)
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

## 🔑 API keys

`malscope auth login [--provider ai|virustotal|abusech|abuseipdb]` asks for the key at a hidden prompt (it needs an interactive terminal) and stores it in the best place available:

| Store | When | Protection |
|---|---|---|
| OS keychain (macOS Keychain, Windows Credential Manager, Secret Service / KWallet) | `keyring` installed: `pip install -e ".[keyring]"` (included in `.[full]`) | Encrypted by the OS, unlocked with your login |
| `~/.config/malscope/credentials.json` (`%APPDATA%\malscope` on Windows) | No keychain backend | File `0600`, folder `0700`, written atomically; stale copies removed when a key moves to the keychain |

A scan looks up each key in this order: **environment variable → keychain → credentials file**. Environment variables (`MALSCOPE_AI_API_KEY`, `MALSCOPE_VT_API_KEY`, `MALSCOPE_ABUSECH_API_KEY`, `MALSCOPE_ABUSEIPDB_API_KEY`) suit CI and containers and always win. The store is read only when the stage that needs the key will run (not with `--offline`, `--no-ai`, `--no-intel` or TLP `amber+strict`/`red` for intel). Wherever it comes from, the key is held in memory only, removed from the environment before any worker starts, and never logged, printed or written to a report. `malscope auth logout --provider …` deletes it from both stores.

## 🚫 Secret check for git

The repository ships git hooks that stop a commit or push which would leak a key, a credentials file or a sample:

```bash
scripts/install-hooks.sh            # once per clone: git config core.hooksPath .githooks
scripts/check-secrets.sh --status   # check everything `git status` shows (staged, modified, untracked)
```

| Hook / mode | Checks |
|---|---|
| `pre-commit` → `--staged` | Lines being committed |
| `pre-push` → `--all` | Every tracked file |
| `--status` (manual) | Staged + modified + untracked files: run it before `git add` |

It looks for API keys and tokens (Anthropic, `MALSCOPE_*`/VirusTotal/abuse.ch/AbuseIPDB assignments, GitHub, AWS, Slack, Google, generic `api_key`/`token`/`password` values, private-key blocks), sensitive files (`.env`, `credentials.json`, `*.pem`, `*.key`, SSH keys, `intel-cache.json`, `malscope-reports/`) and executables (MZ/ELF/Mach-O headers — samples never belong in git). Matches are shown as `file:line <hidden>`; the value is never printed. Deliberate test values: add `secret-scan: allow` to the line, or a path to `.secretscan-allow`.

## 🤖 AI stage & privacy

- **Provider:** Anthropic Claude via the Messages API (uses the `anthropic` SDK if installed, otherwise plain HTTPS from the standard library). Model, timeout and retries are configurable (`[ai]` in the config).
- **Key:** `malscope auth login` (keychain / private file) or `MALSCOPE_AI_API_KEY`. `ANTHROPIC_API_KEY` is used only if you opt in with `ai.allow_anthropic_env_key = true`, so a key that happens to be in your shell is not consent to send data.
- **What is masked before sending:** e-mail addresses, user names and home paths, internal IPs/hostnames, organisation keywords, URL query strings, secrets (`password=`, tokens, JWTs, PEM keys, AWS keys), Turkish ID numbers, IBANs, card numbers. If masking fails, nothing is sent.
- **TLP:** `--tlp red` disables the AI entirely; `amber+strict` and `red` also stop hashes from being sent.
- **See it yourself:** `--debug-ai-payload payload.json` writes the exact masked payload to a private file.

Details: [`docs/user/ai-and-privacy.md`](docs/user/ai-and-privacy.md) · design: [`docs/design/03_AI_SCORING.md`](docs/design/03_AI_SCORING.md).

---

## 🌐 Threat intelligence (IOC lookups)

malscope extracts IOCs from every artifact (`STR-001` network: URL, domain, IPv4/IPv6, e-mail; `STR-027` host: MD5/SHA-1/SHA-256, registry key, file path, mutex) and lists them in every report. With API keys it then looks up **only the important ones** — not every string it found:

| Looked up | When |
|---|---|
| SHA-256 of the submitted file | always |
| SHA-256 of embedded content | executables, scripts and documents inside the file, or any child with a medium+ finding; strongest first (`max_hashes = 3` in total) |
| URL · domain · IP | only when a finding of `min_severity` (default **medium**) names it in its evidence, or it sits in an artifact with a high/critical finding (`max_network = 5`) |
| Never | e-mail, path, registry, mutex; `.invalid` / `.test` / `.example` / `.local` / `.onion` names, documentation and private IP ranges, your `ioc.allowlist` and `redaction.internal_domains`; popular hosts such as `microsoft.com` unless a finding names them directly |

| Provider | Key (environment) | Indicators |
|---|---|---|
| VirusTotal | `MALSCOPE_VT_API_KEY` | hash · URL · domain · IP (GET lookups only; URLs are never submitted for scanning) |
| MalwareBazaar | `MALSCOPE_ABUSECH_API_KEY` | hash |
| URLhaus | `MALSCOPE_ABUSECH_API_KEY` | URL · domain · IPv4 |
| ThreatFox | `MALSCOPE_ABUSECH_API_KEY` | URL · domain · IP |
| AbuseIPDB | `MALSCOPE_ABUSEIPDB_API_KEY` | IP |

Every looked-up indicator appears in the report with its verdict — `MALICIOUS`, `SUSPICIOUS`, `clean`, `not found`, `error` or `skipped` — and the answer of each provider; **indicators no provider knows are listed as `not found`**, so an empty result is visible rather than silent. The JSON report adds the provider permalinks. Answers are cached for 24 hours (`~/.cache/malscope`, mode 0600) so repeated scans do not burn the VirusTotal quota; the VirusTotal rate limit (4/min) and a per-report time budget are respected.

Console section (example with simulated provider answers):

```
Intel      : 3 indicator(s) looked up · 2 MALICIOUS · 1 not found (VirusTotal, MalwareBazaar, URLhaus, ThreatFox)
  MALICIOUS   hash   f9bffd050b373dc99d878c2eecc6797959d83b052a45f604c30b13c505635710  (submitted file)
              VirusTotal 41/62 (trojan.powershell/downloader) · MalwareBazaar not found
  MALICIOUS   url    hxxp://update-cdn-check[.]ru/stage2.ps1  (SCR-005, critical)
              VirusTotal 9/94 · URLhaus MALICIOUS (malware_download, online) · ThreatFox not found
  NOT FOUND   ipv4   45[.]133[.]1[.]20  (in an artifact with a critical finding)
              VirusTotal not found · URLhaus not found · ThreatFox not found · AbuseIPDB not found
```

The verdicts are shown next to the score; they do not change it. **OPSEC:** a lookup tells the provider (and, for public services, possibly the attacker) that the indicator is being investigated. For targeted samples use `--offline`, `--no-intel` or `--tlp amber+strict`/`red` (both disable lookups).

---

## 📝 Logging & configuration

```bash
malscope scan sample.bin -v                    # INFO
malscope scan sample.bin -vv --log-format json # DEBUG, JSON lines on stderr (SIEM-ready)
malscope config show                           # effective config and where each value came from
malscope scan sample.bin -c my.toml            # TOML config (limits, checks, AI, intel, report, IOC, paths)
```

| Environment variable | Purpose |
|---|---|
| `MALSCOPE_AI_API_KEY` | Anthropic API key for the AI score |
| `MALSCOPE_CONFIG` | Default config file |
| `MALSCOPE_VT_API_KEY` | VirusTotal key (threat-intelligence lookups) |
| `MALSCOPE_ABUSECH_API_KEY` | abuse.ch key (MalwareBazaar, URLhaus, ThreatFox) |
| `MALSCOPE_ABUSEIPDB_API_KEY` | AbuseIPDB key |
| `MALSCOPE_OFFLINE` | Disable all network access (AI and threat intelligence) |
| `MALSCOPE_NO_AI` | Disable the AI score |
| `MALSCOPE_NO_INTEL` | Disable the threat-intelligence lookups |
| `MALSCOPE_LOG_FORMAT` | `text` or `json` |

All config keys with defaults: [`docs/user/cli-reference.md`](docs/user/cli-reference.md) (generated from `src/malscope/config/defaults.toml`).

---

## 🛡 Safety model

malscope reads bytes; it does not run them. Parsing happens in a **spawned worker process** with a minimal environment (no API key, no proxy credentials), a socket guard, resource limits and a watchdog that hard-kills a stuck parser. Archives and disk images are **never extracted to disk**; member names are never used as paths. Limits (depth 8, child count, total bytes, compression ratio, per-artifact timeout) are enforced while decompressing.

Still, you are handling malware: run malscope as an unprivileged user, keep samples in password-protected archives, and use an analysis VM for targeted or unknown samples. Threat model: [`docs/design/04_SECURITY.md`](docs/design/04_SECURITY.md) · reporting vulnerabilities: [`SECURITY.md`](SECURITY.md).

---

## 🧪 Quality gates

```bash
python -m pytest -q                       # 1,995 tests: unit, integration, security, QA, calibration, ReDoS
ruff check src tests tools && black --check src tests tools
mypy --strict src/malscope
python tools/seclint.py src               # forbidden-API scan (eval, pickle, subprocess, extractall …)
python tools/catalog_sync.py              # registered checks == catalogue
scripts/check-secrets.sh --all            # no keys, credentials files or executables in tracked files
```

All test samples are generated in code by [`tests/fixtures/builders`](docs/dev/fixture-builders.md) — inert files with marker strings, `.invalid` domains and documentation IP ranges. **The repository contains no real malware.**

---

## 📁 Repository layout

```
.
├── README.md · CHANGELOG.md · CONTRIBUTING.md · SECURITY.md · LICENSE · NOTICE
├── pyproject.toml                  # stdlib-only core; extras: pe, office, dotnet, lnk, yara, ai, xml, keyring, full, dev
├── .github/                        # issue & PR templates
├── .githooks/                      # pre-commit / pre-push secret check
├── src/malscope/
│   ├── cli/                        # scan · checks · config · auth · version
│   ├── pipeline/                   # intake, walker, engine, aggregate, correlate, orchestrator
│   ├── worker/                     # isolated worker process, supervisor, JSON IPC, network guard
│   ├── analyzers/                  # typedetect + stdlib parsers (PE, .NET, ELF, OLE/VBA, OOXML, RTF, PDF, LNK, archives, HTML)
│   ├── extractors/                 # in-memory child extraction with bomb/traversal limits
│   ├── checks/                     # 185 checks in 13 families (gen, str, pe, net, elf, off, rtf, pdf, lnk, scr, arc, htm, win)
│   ├── correlation/                # 11 chain rules (CMB)
│   ├── scoring/                    # deterministic scorer, weights.toml, AI + TI HTTPS transports, redaction, injection guard
│   ├── intel/                      # threat intelligence: IOC selection, providers, cache, lookup service
│   ├── reporting/                  # console, JSON, Markdown, HTML
│   ├── safety/                     # bounded I/O, safe names/fs/XML, text sanitising, defang
│   ├── config/                     # defaults.toml + loader
│   └── core/                       # models, check registry, contracts
├── tests/                          # 1,995 tests; fixtures/builders generate harmless samples
├── scripts/                        # check-secrets.sh · install-hooks.sh
├── tools/                          # seclint · catalog_sync · new_check · gen_config_doc
└── docs/
    ├── user/                       # install, quick start, CLI reference, reading reports, AI & privacy
    ├── dev/                        # writing a check / a parser, fixture builders
    ├── design/                     # PRD, check catalogue, AI scoring, security, architecture
    ├── review/                     # QA, security, analyst and code reviews + fix reports
    ├── reference/                  # static analysis checklist the catalogue is based on
    ├── examples/  schema/  screenshots/  security/
```

---

## 🛡 Disclaimer

Static analysis gives **decision-support indicators, not proof**. A low score means "no static evidence was found within the analysed scope", not "safe": packed, encrypted or staged payloads may hide behaviour that only dynamic analysis reveals. Scoring weights are example values and need calibration on your own data. Follow your organisation's incident-response procedures before acting on a verdict.

## 🤝 Contributing

Issues and PRs are welcome — especially new checks and false-positive / false-negative reports with a harmless reproduction. A new check is one module with a `@check(...)` decorator; it is discovered automatically. Read [`CONTRIBUTING.md`](CONTRIBUTING.md) first, and **never attach live malware** to an issue: share the SHA256 and the finding instead.

## 📄 License

[Apache 2.0](LICENSE)
