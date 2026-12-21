# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- **More IOC types**: `STR-001` now also extracts IPv6 and e-mail addresses; the new `STR-027` extracts file hashes (MD5/SHA-1/SHA-256), registry keys, file paths in user-writable locations and mutex names. Every report lists them (196 checks).
- **Threat-intelligence lookups** of the important IOCs at VirusTotal, MalwareBazaar, URLhaus, ThreatFox and AbuseIPDB (`malscope/intel`). Only passive lookups (nothing uploaded, no scan submission); only the submitted file's hash, embedded executables/scripts and network IOCs tied to a medium+ finding are looked up; indicators no provider knows are reported as `not found`. New `threat_intel` report section (console, JSON, Markdown, HTML), `[intel]` config, `--no-intel` / `MALSCOPE_NO_INTEL`, keys from `MALSCOPE_VT_API_KEY`, `MALSCOPE_ABUSECH_API_KEY`, `MALSCOPE_ABUSEIPDB_API_KEY`; VirusTotal rate limit and circuit breaker shared by every file of a directory scan, per-report time budget, a 24 h answer cache, and a warning when a provider rejects the key or the quota is exhausted. `--offline` and TLP `amber+strict`/`red` disable the lookups.

### Removed

- The GitHub Actions workflow (`.github/workflows/ci.yml`); run the checks in `CONTRIBUTING.md` locally.

### Fixed

- **Script member access read as a domain**: a bare domain followed by `=` or `(` (`a.download = name` in HTML smuggling pages) is no longer reported as an IOC.
- **Short look-alike domains in binary data**: in binary artifacts a bare domain needs 8+ characters and a non-numeric second-level label of 3+ characters (`t.me`, `bit.ly` and similar short hosts exempt), so printable islands such as `2.eg` or `f.cm` are no longer reported.
- **STR-001 false domains from PDF fonts**: a two-letter TLD now has to be a delegated country-code TLD (`3.nb` is no longer reported), and decoded PDF font-program and image streams add only printable runs of 8+ bytes to the text view instead of their raw glyph/pixel bytes.

## [0.1.0] — 2026-11-02

First public release (MVP).

### Added

- **Static analysis pipeline**: intake → hashing → real-type detection → recursive extraction → check engine → aggregation/suppression → correlation → deterministic score → AI score → reports.
- **195 checks** in 14 families (GEN, STR, PE, NET, ELF, OFF, RTF, PDF, LNK, SCR, ARC, HTM, WIN) plus 11 chain correlations (CMB), each with severity, ATT&CK mapping, severity rationale and false-positive note.
- **Standard-library parsers** for PE/.NET, ELF, OLE/CFB + VBA (MS-OVBA), OOXML, RTF, PDF, LNK, ZIP/TAR/GZIP/ISO, HTML/SVG and scripts — no third-party dependency required.
- **Check counting**: every run reports how many checks were evaluated (`passed + hit`), not applicable, skipped and errored.
- **Deterministic score** (`weights.toml` det-v1.1.0) with a per-finding contribution breakdown, category caps and severity floors.
- **AI score** (Anthropic Claude): structured output, masked/redacted finding summary only (never the file), prompt-injection defences, critical floor, fallback to the deterministic score.
- **Reports**: console, JSON (versioned schema), Markdown, single-file HTML (escaped, CSP).
- **Isolation & limits**: parsing in a spawned, network-less worker with time/memory limits and hard kill; decompression-bomb, path-traversal and recursion protection; secrets scrubbed from the worker environment.
- **CLI**: `scan`, `checks list/show`, `config show`, `version`; `--fail-on`, `--tlp`, `--no-ai`, `--offline`, `--yara-rules`, JSON logs.
- Design, security, QA, analyst and code review documents under `docs/`.

[Unreleased]: https://github.com/oguzpamuk/malscope/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/oguzpamuk/malscope/releases/tag/v0.1.0
