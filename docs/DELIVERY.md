# malscope v0.1.0 — Delivery Note

**Date:** 2026-11-02 · **Status:** MVP complete, GO after the security review (with the accepted residual risks below)

## What is delivered

An extension-independent, pipeline-based **static** malware analysis tool. On every scan it gives:

- how many checks ran (`passed + hit`), and how many were not applicable / skipped / errored,
- the findings with their severity (`critical/high/medium/low/info`), evidence, location, ATT&CK, **severity rationale**, **FP note** and **score contribution**,
- the deterministic risk score (0–100) and the **AI score** (0–100, verdict, confidence, rationale)

as console output, JSON (with a schema), Markdown and HTML. Example outputs: [examples/](examples/).

| Measure | Value |
|---|---|
| Number of checks | 195 (14 families + 11 chain correlations); each check is counted once for every artifact it applies to |
| Supported real types | PE/.NET/ELF/Mach-O (basic), OLE/OOXML/VBA/XLM, RTF, PDF, LNK, scripts (PS/VBS/JS/BAT/HTA/WSF/Python/Shell/PHP), ZIP/TAR/GZIP/ISO (7z/RAR listing only), HTML/SVG, .url/.library-ms/.scf/.msc, EML, extension-less blobs |
| Core dependencies | None (Python ≥ 3.11 standard library only; the PE/OLE/LNK/PDF/RTF/ISO parsers are written with the stdlib) |
| Tests | 1,886 tests, all passing (unit, integration, security, QA, calibration, ReDoS) |
| Quality gates | ruff, black, `mypy --strict` (364 files), seclint (forbidden APIs) 0 errors, catalog in exact sync |
| Docstring coverage | 100% of modules/public API; every check module has its ID, what/why, severity rationale and FP note |

## Calibration result (harmless synthetic scenarios, `--no-ai`)

| Group | Result |
|---|---|
| 13 benign files (exe, xlsx, html, bat, docx, ps1, pdf, txt, zip, rtf, xlsm, js, lnk) | 12 score ≤ 10; `team_macro.xlsm` (auto-executing macro) 28 = "suspicious" |
| 10 malicious chains (LNK, double extension, RTF Equation, ISO loader, macro doc/docm, PDF OpenAction, HTML smuggling, PS stager, XLM) | 9 score ≥ 70 = "malicious"; `xlm_autoopen.xls` 28 (BIFF XLM formula extraction is next phase) |

Scores are computed with example weights (`weights.toml` det-v1.1.0, `calibrated = false`); they must be calibrated against a real, labelled corpus.

## Team process

| Phase | Who | Output |
|---|---|---|
| Design | PM, Malware Analyst, AI Engineer, Security Engineer, Architect | [design/](design/) 01–05 |
| Development | 5 parallel developers (WP-1..WP-5) | `src/malscope` |
| Review | QA, Security, Malware Analyst, Code Reviewer | [review/](review/) |
| Fixes | 3 rounds (analyst, QA, security) + lead integration fixes | `*_FIX_REPORT.md` |

## Lead decisions (summary)

- AI is on by default but runs only with the `MALSCOPE_AI_API_KEY` environment variable; a key in the config is an error. A masked finding summary (≤ 32 KB) is sent to the AI, never the file. With a critical finding the final score is ≥ 70; if the sample contains prompt-injection text, the AI score cannot go below the deterministic score. `--tlp red` disables the AI completely.
- `--fail-on SEV`: exit 10 if at least one unsuppressed finding is ≥ SEV.
- The same content (SHA256) is scanned once; the names of the copies are listed in `summary.json`.
- One observation produces one finding and stays on the artifact with the most precise location (the container "echo" is suppressed; suppressed findings appear in the report but are not counted).

## Accepted residual risks (lead sign-off)

1. On an artifact killed by the watchdog during analysis, checks that need a model do not run; a counted "parser resource exhaustion — possible evasion" (high) finding is produced and the score is at least `suspicious`.
2. Legitimate but very large files may also get this finding (FP).
3. A compromised worker running as root could read orchestrator memory → run the tool as a separate, unprivileged user (the tool warns when run as root).
4. The temporary directory of a scan killed with SIGTERM is swept on the next run (after 24 hours).
5. A person's name in a file name may reach the AI summary unmasked; in sensitive environments use `--tlp red` or `--no-ai`.
6. A hashed dependency lock could not be produced in this (offline) environment; produce one for enterprise installations with the [security/dependencies.md](security/dependencies.md) guide.

## Next phase (backlog)

- Structural clean-up (code review CR-02/04/05/06): moving the 224 inline regexes into the single `PatternRegistry`, merging the two check helper libraries, moving small header-reading/decoding jobs from checks into analyzers.
- XLM formula extraction from BIFF; extracting embedded/polyglot PEs as children (ANL-12); 7z/RAR content analysis.
- Score calibration against a real, labelled corpus; validation of AI scoring with the live Anthropic API (no API key was available in this environment; tested end to end with the mock provider).
- Coverage measurement and hypothesis-based fuzzing. (There is no hosted CI; run the checks in CONTRIBUTING.md locally on Python 3.11/3.12/3.13.)
