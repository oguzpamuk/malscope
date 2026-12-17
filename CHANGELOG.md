# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Fixed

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
