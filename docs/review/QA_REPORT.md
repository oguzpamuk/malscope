# malscope: Independent QA Verification Report

| Field | Value |
|---|---|
| Role | Senior QA / Test Automation (security tools) |
| Date | 2026-11-02 |
| Version reviewed | `0.1.0.dev0`, catalog `2026.10`. Base: commit `50c5665` (including lead fixes 32d8b17 + db9dfa5) + `fab3645` (packaging). During the review, **uncommitted** lead changes appeared in the working tree (WIP, 24 files: GEN-001..006 name source, GEN-007, GEN-017, SCR, deterministic score). Their effect is noted separately. |
| Environment | Linux, Python 3.13.18 (3.11/3.12 smoke only), root user. `yara-python`, `oletools`, `hypothesis`, `pytest-cov`, `bandit` **not available**. No PyPI access. |
| Rule | Product code was not changed. Only `tests/qa/` and this report were added. |
| New tests | `tests/qa/test_qa_review.py`: 21 tests. 7 pass (verified fixes), 14 `xfail(strict=True, reason="BUG-xx")`. |
| Existing test suite | `pytest`: **1101 passed** (43.9 s). `tests/integration/test_review_regressions.py`: 2 passed. |

## 0. Executive summary

- **AC result: 16 PASS · 12 PARTIAL · 1 FAIL** (29 criteria). FAIL: AC-25 (`--fail-on`). Most PARTIALs are due to tools missing from the environment (yara, hypothesis, coverage, pytest on 3.11/3.12) or the bugs below.
- **No crashes.** 572 scans in total (52 fixtures one by one, a directory scan, 408 mutation fuzz inputs, 33 AC inputs, edge cases). Check `error` status **0**, `crash` 0. The counting invariant (AC-06) held in every report. 96 of 96 JSON reports matched the schema.
- **Lead fixes (1)-(4) verified.** `autoopen.docm` now gives 2 findings instead of 4: OFF-001 on `vbaProject.bin`, OFF-002 on `Module1.vba`. CMB-001 appears only on the outermost document (verified with `.docm` and `zip > .docm`). GEN-009 no longer appears for an ISO member PE. The A4b "member echo" suppresses repeated STR/GEN findings on ISO, OLE and HTML parents. One gap remains: when the evidence value differs (offset difference, different text), parent/child double reporting continues (BUG-18).
- **Open bugs (status of the 18 bugs found on base 50c5665):**
  - 5 **major** open: BUG-01, BUG-06, BUG-07, BUG-08, BUG-18.
  - 8 **minor** open: BUG-02, 03, 09, 10, 11, 13, 14, 15, 17.
  - BUG-04, BUG-05, BUG-12 and BUG-16 were closed by the WIP in the working tree, but **not committed**.
  - No blockers.

---

## 1. Acceptance criteria (AC-01..AC-29)

All commands were run as `cd malscope && PYTHONPATH=src python -m malscope ...`. "suite" means the criterion is covered by existing automated tests and those tests pass (1101 passed).

| AC | Status | Evidence (command → observation) |
|---|---|---|
| AC-01 | **PARTIAL** | `scan <file>` and `scan /tmp/qa_fx` (52 files) ran: 52 reports + `summary.json`, rc 0. The symlink in the directory was not followed. But skipped symlinks and unreadable or non-existent paths are not listed anywhere; a non-existent path gives rc 0 and no output (BUG-01, BUG-03). |
| AC-02 | **PARTIAL** | MZ content given the names `invoice.pdf`, `photo.jpg` and `çöğüş_文件.pdf` got type `pe_exe`; GEN-001 high and CMB-004 critical were produced. For the **extension-less** `noext` the type `pe_exe` is correct, but no GEN-001 was produced (BUG-09). |
| AC-03 | **PARTIAL** | Correctly mapped: 7z, rar(rar5), cab, gzip, tar, iso, elf, lnk, ole(doc), rtf, png/gif/jpeg, PDF at offset 500, Mach-O 64, fat Mach-O (`macho/fat`), jar, apk, msix, wheel, xpi(browser_extension), docx. Wrongly mapped: a Java class was typed `jar/java_class`; 29 checks became `parse_failed` and coverage fell to 40% (BUG-10). ODF typed `zip/None`, VSIX and NuGet typed `ooxml/ooxml` (BUG-11). |
| AC-04 | PASS | The trees `zip > a.iso > X.LNK > lnk.cmdline` (depth 3) and `zip > d.docm > word/vbaProject.bin > Module1.vba` (depth 3) were produced correctly. Every node has its parent, `location.kind` (archive_entry, disk_image_entry, ooxml_part, vba_module, lnk_field) and `extractor@1.0.0` filled in. |
| AC-05 | PASS | mtime, atime, size and sha256 unchanged before and after the scan. In the JSON `sha256_before == sha256_after`, `integrity_error` null. 3 targets scanned with an isolated `TMPDIR=/tmp/qa_tmproot`; no directory left behind. (The `malscope-*` directories seen under `/tmp` belong to other concurrently running processes.) |
| AC-06 | PASS | The equality `passed+hit+n/a+skipped+error = 194 × artifacts` held in 52 fixtures, 33 AC inputs, 10 edge cases and 407 fuzz reports. An invariant violation is expected to give exit 1; never seen. |
| AC-07 | **PARTIAL** | The console's "N checks" and "N evaluated" values equal `passed+hit` in the JSON for 52/52 fixtures. The `by_artifact` totals, the `check_results` status counts, `finding_stats` and the `hit` pairs vs. the finding set are also fully consistent. The YARA part (50 rules = 1 check, `yara_rules_evaluated=50`) could not be verified without a real yara-python; only a stub (TST-003) exists in the suite. |
| AC-08 | PASS (suite) | `tests/integration/test_e2e_scan.py`: TST-004 raises `RuntimeError`, the pair `(TST-004, A-0002)` gets `error`, the other checks continue. Error 0 on real checks during fuzzing. |
| AC-09 | PASS | yara-python and oletools are not in the environment. GEN-020 becomes `skipped: missing_dependency`; the console shows "Missing optional packages: yara-python"; the suite is green. Note: the sub-reason is named `dependency_missing` in the PRD and `missing_dependency` in the code and user docs (BUG-19, documentation). |
| AC-10 | PASS | 96 JSON reports validated with `report_json_schema()` (the suite's validator was used): 0 violations. The `severity` set is {info, low, medium, high, critical}. |
| AC-11 | PASS | `hidden_loader.iso` scanned twice with `--no-ai`. With the time/duration fields and `run_id` removed, the JSONs are identical. |
| AC-12 | PASS (suite) | `tests/unit/scoring/test_deterministic.py`. Additional observation: every fixture with a critical has a score ≥ 70 (e.g. ps1 → 70, msc → 70). |
| AC-13 | PASS (suite) | `test_service.py` / `test_validate_injection.py`. Manual test: with `[ai] provider="mock"` + `MALSCOPE_AI_API_KEY=dummy`, `final_score_source=ai`, `ai.status=ok`, rc 0. |
| AC-14 | PASS (suite) | `test_policy_and_decide.py`: clamp/`ai_clamped`. |
| AC-15 | PASS (suite) | `test_redact_summary.py`. Manual test: mock payload 2722 B; sha256 written to the report. |
| AC-16 | PASS (suite) | `tests/unit/worker/test_netguard.py`, `test_service.py` (offline socket). |
| AC-17 | **PARTIAL** | A zip bomb unpacking to 1 GiB (1.04 MB): ARC-005 high and GEN-022 produced, RSS about 39 MB, no disk writes. But the time is **11.27 s** (target ≤ 10 s). 6.8 s of it is spent in the STR-004 regex (BUG-06). |
| AC-18 | PASS | For a zip with `../../etc/passwd`, `/abs/path`, `C:\x` and a symlink entry, ARC-001 high was produced; 4 of 4 evidence items are in the report. No `/abs` or new `passwd` appeared on the FS. |
| AC-19 | **PARTIAL** | A zip nested 20 levels deep stopped at depth 8: 9 artifacts, `limit_events: depth`, `not_analyzed_reason=limit_reached`, GEN-022. There is no self-containing (quine) archive fixture, so that could not be tested. |
| AC-20 | **PARTIAL** | 408 mutations (truncation, byte corruption, appending, boundary values) generated from the 52 fixtures: 0 crashes, 0 `error`, 81 reports `analysis_incomplete`. hypothesis is not installed, so 10,000 inputs could not be run. For a truncated OLE, 16 checks became `parse_failed` but there is **no GEN-012 finding** (BUG-07). No corrupt-file finding for a truncated PE (300 B) and PDF. |
| AC-21 | PASS | `<script>alert(1)</script>`, ANSI and OSC sequences tried in both content and file name. The HTML contains only `&lt;script&gt;`, CSP `default-src 'none'; script-src 'none'`; the number of ESC (0x1b) in HTML, MD and console is 0. On the console the file name appears as `ansi\x1b[31m...` and RTLO as `\u{202E}`. |
| AC-22 | PASS (suite) | `tests/support/malscope_testplugins` (TST-001..010 via entry point) run in the scan; the core does not change. |
| AC-23 | **PARTIAL** | `checks list`: 194 checks, 14 families (≥ 120). I did not independently verify the requirement of a positive and a negative fixture per check with a CI script (`tests/checks/scr/test_wp4_catalog_contract.py` and `tools/catalog_sync.py` exist). |
| AC-24 | **PARTIAL** | `python tools/seclint.py src`: 0 errors, 223 warnings (mostly SL012 `re.compile`). The `eval/exec/subprocess` matches in `src` are only regex and docstring text. Bandit is not installed. |
| AC-25 | **FAIL** | rc 2 for invalid config (broken TOML, unknown key, `api_key` in config): correct. But `traversal.zip` with a high finding (ARC-001 high, score 15) returned **rc 0** with `--fail-on high`. `--fail-on` looks at the final risk level, not at finding severity (BUG-08). |
| AC-26 | **PARTIAL** | 1 MB PE: 2.45 s (target 3 s). 10 MB PE: **10.82 s** (target 10 s; not the reference machine). 50 files with `--jobs 4`: 15 s, i.e. an estimated ~5 min for 1000 files. The 50 MB/200-child zip was not tried. |
| AC-27 | **PARTIAL** | With `MALSCOPE_AI_API_KEY=sk-ant-QA-SECRET-XYZ`, the key appears in none of the `-vv`, json, md, html and `--debug-ai-payload` outputs. There is **no** `config show` command (BUG-15). | <!-- secret-scan: allow -->
| AC-28 | PASS | For `sample.bat.fixture` with no findings: "clean" (and its Turkish equivalent) does not appear in console, MD or HTML. The no-evidence statement and "Coverage: 98.5%" are shown. |
| AC-29 | **PARTIAL** | Suite 1101 passed on 3.13. No pytest on 3.11 and 3.12; smoke scan of `autoopen.docm` rc 0. No coverage tool (pytest-cov), so line coverage could not be measured. |

**Total:** PASS 16 (04, 05, 06, 08, 09, 10, 11, 12, 13, 14, 15, 16, 18, 21, 22, 28) · PARTIAL 12 (01, 02, 03, 07, 17, 19, 20, 23, 24, 26, 27, 29) · FAIL 1 (25).

---

## 2. Fixture scan (13 families, 52 files)

Command: `python tests/fixtures/build_fixtures.py --out /tmp/qa_fx`. Each file was also scanned with `scan F --no-ai --no-color --json R` (local scan script). The table shows results on base **50c5665**. The second-to-last column is the score of the same fixture on the WIP working tree.

Columns: "Art." number of artifacts. "skipped" sub-reasons: dep = missing_dependency (yara-python), parse = parse_failed. The severity distribution includes only counted (unsuppressed) findings. The number of suppressed findings is in parentheses.

| Fixture | Real type/subtype | Art. | passed+hit (p/h) | n/a | skipped | error | Findings (supp.) | C/H/M/L/I | Score · verdict (50c5665) | Score · verdict (WIP) | Time s | rc |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| `arc/bomb_20mb.zip` | zip | 1 | 60 (57/3) | 133 | 1 (dep:1) | 0 | 3 (0) | 0/1/1/0/1 | 30 · suspicious | 20 · suspicious | 0.7 | 0 |
| `arc/double_ext.zip` | zip | 3 | 148 (145/3) | 431 | 3 (dep:3) | 0 | 3 (0) | 1/2/0/0/0 | 70 · malicious | 70 · malicious | 0.66 | 0 |
| `arc/encrypted_flag.zip` | zip | 1 | 60 (58/2) | 133 | 1 (dep:1) | 0 | 2 (0) | 0/2/0/0/0 | 30 · suspicious | 30 · suspicious | 0.71 | 0 |
| `arc/hidden_loader.iso` | iso | 4 | 247 (230/17) | 525 | 4 (dep:4) | 0 | 15 (2) | 2/5/3/2/3 | 76 · malicious | 77 · malicious | 0.68 | 0 |
| `arc/traversal.zip` | zip | 2 | 104 (103/1) | 282 | 2 (dep:2) | 0 | 1 (0) | 0/1/0/0/0 | 15 · likely_benign | 20 · suspicious | 0.64 | 0 |
| `elf/no_sections` | elf | 1 | 59 (58/1) | 134 | 1 (dep:1) | 0 | 1 (0) | 0/0/1/0/0 | 8 · likely_benign | 8 · likely_benign | 0.62 | 0 |
| `elf/rwx_preload.so` | elf | 1 | 59 (55/4) | 134 | 1 (dep:1) | 0 | 4 (0) | 0/2/1/0/1 | 25 · suspicious | 28 · suspicious | 0.65 | 0 |
| `gen/png_pe_polyglot.png` | image/png | 2 | 96 (91/5) | 290 | 2 (dep:2) | 0 | 4 (1) | 0/2/0/1/1 | 18 · likely_benign | 20 · suspicious | 0.65 | 0 |
| `htm/clickfix.html` | html | 2 | 115 (110/5) | 271 | 2 (dep:2) | 0 | 4 (1) | 2/1/1/0/0 | 70 · malicious | 70 · malicious | 0.66 | 0 |
| `htm/onload.svg` | svg | 2 | 115 (111/4) | 271 | 2 (dep:2) | 0 | 4 (0) | 0/1/2/1/0 | 26 · suspicious | 20 · suspicious | 0.65 | 0 |
| `htm/phish.html` | html | 1 | 59 (55/4) | 134 | 1 (dep:1) | 0 | 4 (0) | 0/0/2/1/1 | 30 · suspicious | 20 · suspicious | 0.63 | 0 |
| `htm/smuggling.html` | html | 4 | 213 (201/12) | 559 | 4 (dep:4) | 0 | 9 (3) | 2/2/3/1/1 | 86 · malicious | 70 · malicious | 0.7 | 0 |
| `lnk/appended.lnk` | lnk | 4 | 216 (210/6) | 556 | 4 (dep:4) | 0 | 6 (0) | 0/2/2/1/1 | 54 · suspicious | 54 · suspicious | 0.68 | 0 |
| `lnk/lolbin_padding.lnk` | lnk | 2 | 118 (109/9) | 268 | 2 (dep:2) | 0 | 9 (0) | 1/2/3/1/2 | 71 · malicious | 72 · malicious | 0.66 | 0 |
| `net/reflective_loader.exe` | dotnet/pe32 | 1 | 76 (73/3) | 117 | 1 (dep:1) | 0 | 3 (0) | 0/0/2/1/0 | 11 · likely_benign | 10 · likely_benign | 0.64 | 0 |
| `off/autoopen.doc` | ole_office/doc | 2 | 118 (116/2) | 268 | 2 (dep:2) | 0 | 2 (0) | 0/1/1/0/0 | 20 · suspicious | 28 · suspicious | 0.65 | 0 |
| `off/autoopen.docm` | ooxml/docm | 3 | 181 (179/2) | 398 | 3 (dep:3) | 0 | 2 (0) | 0/1/1/0/0 | 20 · suspicious | 28 · suspicious | 0.66 | 0 |
| `off/dde.docx` | ooxml/docx | 1 | 69 (68/1) | 124 | 1 (dep:1) | 0 | 1 (0) | 0/1/0/0/0 | 20 · suspicious | 20 · suspicious | 0.64 | 0 |
| `off/encrypted.doc` | ole_office/encrypted_ooxml | 1 | 69 (67/2) | 124 | 1 (dep:1) | 0 | 2 (0) | 0/0/1/0/1 | 15 · likely_benign | 10 · inconclusive | 0.64 | 0 |
| `off/follina.docx` | ooxml/docx | 1 | 69 (65/4) | 124 | 1 (dep:1) | 0 | 3 (1) | 1/1/0/0/1 | 70 · malicious | 70 · malicious | 0.64 | 0 |
| `off/ole10native.doc` | ole_office/doc | 2 | 113 (109/4) | 273 | 2 (dep:2) | 0 | 3 (1) | 0/1/2/0/0 | 38 · suspicious | 33 · suspicious | 0.65 | 0 |
| `off/remote_template.docx` | ooxml/docx | 1 | 69 (66/3) | 124 | 1 (dep:1) | 0 | 2 (1) | 0/1/0/0/1 | 20 · suspicious | 20 · suspicious | 0.63 | 0 |
| `off/xlm_hidden.xls` | ole_office/xls | 1 | 69 (67/2) | 124 | 1 (dep:1) | 0 | 2 (0) | 0/1/1/0/0 | 28 · suspicious | 28 · suspicious | 0.62 | 0 |
| `off/xxe.docx` | ooxml/docx | 1 | 69 (68/1) | 124 | 1 (dep:1) | 0 | 1 (0) | 0/0/0/0/1 | 0 · no_static_evidence | 0 · no_static_evidence | 0.62 | 0 |
| `pdf/embedded.pdf` | pdf | 2 | 104 (100/4) | 282 | 2 (dep:2) | 0 | 4 (0) | 0/1/3/0/0 | 53 · suspicious | 33 · suspicious | 0.63 | 0 |
| `pdf/launch.pdf` | pdf | 2 | 120 (118/2) | 266 | 2 (dep:2) | 0 | 2 (0) | 0/2/0/0/0 | 40 · suspicious | 40 · suspicious | 0.62 | 0 |
| `pdf/obfuscated_names.pdf` | pdf | 2 | 110 (105/5) | 276 | 2 (dep:2) | 0 | 5 (0) | 0/2/2/1/0 | 45 · suspicious | 38 · suspicious | 0.63 | 0 |
| `pdf/openaction_js.pdf` | pdf | 2 | 110 (107/3) | 276 | 2 (dep:2) | 0 | 3 (0) | 0/1/2/0/0 | 35 · suspicious | 20 · suspicious | 0.62 | 0 |
| `pe/injection_imports.exe` | pe_exe/pe32 | 1 | 87 (84/3) | 106 | 1 (dep:1) | 0 | 3 (0) | 0/1/0/1/1 | 11 · likely_benign | 20 · suspicious | 0.62 | 0 |
| `pe/min_x64.dll` | pe_dll/pe32+ | 1 | 85 (82/3) | 108 | 1 (dep:1) | 0 | 3 (0) | 0/1/0/1/1 | 25 · suspicious | 25 · suspicious | 0.62 | 0 |
| `pe/min_x86.exe` | pe_exe/pe32 | 1 | 87 (85/2) | 106 | 1 (dep:1) | 0 | 2 (0) | 0/0/0/1/1 | 5 · likely_benign | 5 · likely_benign | 0.61 | 0 |
| `pe/signed_after_cert.exe` | pe_exe/pe32 | 2 | 131 (128/3) | 255 | 2 (dep:2) | 0 | 3 (0) | 0/0/1/0/2 | 8 · likely_benign | 8 · likely_benign | 0.63 | 0 |
| `pe/tls_overlay_resource.exe` | pe_exe/pe32 | 3 | 212 (203/9) | 357 | 13 (dep:3,parse:10) | 0 | 7 (2) | 0/3/0/3/1 | 35 · suspicious | 35 · suspicious | 0.81 | 0 |
| `pe/upx_rwx.exe` | pe_exe/pe32 | 1 | 87 (82/5) | 106 | 1 (dep:1) | 0 | 5 (0) | 0/1/1/2/1 | 25 · suspicious | 20 · suspicious | 0.62 | 0 |
| `rtf/equation.rtf` | rtf | 2 | 123 (118/5) | 263 | 2 (dep:2) | 0 | 5 (0) | 1/1/2/0/1 | 70 · malicious | 70 · malicious | 0.64 | 0 |
| `rtf/ole2link.rtf` | rtf | 2 | 106 (102/4) | 280 | 2 (dep:2) | 0 | 4 (0) | 1/0/2/0/1 | 70 · malicious | 70 · malicious | 0.63 | 0 |
| `scr/sample.bat.fixture` | bat | 1 | 66 (66/0) | 127 | 1 (dep:1) | 0 | 0 (0) | 0/0/0/0/0 | 0 · no_static_evidence | 0 · no_static_evidence | 0.63 | 0 |
| `scr/sample.hta.fixture` | hta | 2 | 125 (122/3) | 261 | 2 (dep:2) | 0 | 3 (0) | 0/1/2/0/0 | 35 · suspicious | 8 · likely_benign | 0.66 | 0 |
| `scr/sample.js.fixture` | js | 1 | 66 (64/2) | 127 | 1 (dep:1) | 0 | 2 (0) | 0/0/1/0/1 | 12 · likely_benign | 10 · likely_benign | 0.62 | 0 |
| `scr/sample.php.fixture` | php | 1 | 65 (65/0) | 128 | 1 (dep:1) | 0 | 0 (0) | 0/0/0/0/0 | 0 · no_static_evidence | 0 · no_static_evidence | 0.62 | 0 |
| `scr/sample.ps1.fixture` | ps1 | 1 | 66 (62/4) | 127 | 1 (dep:1) | 0 | 4 (0) | 1/1/1/0/1 | 70 · malicious | 70 · malicious | 0.62 | 0 |
| `scr/sample.ps1_encoded.fixture` | **text** | 2 | 110 (108/2) | 276 | 2 (dep:2) | 0 | 2 (0) | 0/2/0/0/0 | 24 · suspicious | 41 · suspicious | 0.62 | 0 |
| `scr/sample.py.fixture` | py | 1 | 67 (67/0) | 126 | 1 (dep:1) | 0 | 0 (0) | 0/0/0/0/0 | 0 · no_static_evidence | 0 · no_static_evidence | 0.62 | 0 |
| `scr/sample.sct.fixture` | sct | 1 | 67 (66/1) | 126 | 1 (dep:1) | 0 | 1 (0) | 0/1/0/0/0 | 12 · likely_benign | 20 · suspicious | 0.63 | 0 |
| `scr/sample.sh.fixture` | sh | 1 | 67 (67/0) | 126 | 1 (dep:1) | 0 | 0 (0) | 0/0/0/0/0 | 0 · no_static_evidence | 0 · no_static_evidence | 0.61 | 0 |
| `scr/sample.vbs.fixture` | vbs | 1 | 66 (64/2) | 127 | 1 (dep:1) | 0 | 2 (0) | 0/0/0/1/1 | 2 · likely_benign | 3 · likely_benign | 0.62 | 0 |
| `scr/sample.wsf.fixture` | wsf | 1 | 67 (67/0) | 126 | 1 (dep:1) | 0 | 0 (0) | 0/0/0/0/0 | 0 · no_static_evidence | 0 · no_static_evidence | 0.62 | 0 |
| `str/strings_fixture.bin` | unknown | 1 | 52 (40/12) | 141 | 1 (dep:1) | 0 | 12 (0) | 0/5/4/2/1 | 55 · suspicious | 56 · suspicious | 0.62 | 0 |
| `win/grimresource.msc` | msc | 1 | 50 (48/2) | 143 | 1 (dep:1) | 0 | 2 (0) | 1/0/0/1/0 | 70 · malicious | 70 · malicious | 0.63 | 0 |
| `win/unc.scf` | scf | 1 | 50 (46/4) | 143 | 1 (dep:1) | 0 | 4 (0) | 0/1/1/1/1 | 23 · suspicious | 24 · suspicious | 0.62 | 0 |
| `win/webdav.library-ms` | library_ms | 1 | 50 (46/4) | 143 | 1 (dep:1) | 0 | 4 (0) | 0/2/0/1/1 | 27 · suspicious | 29 · suspicious | 0.62 | 0 |
| `win/webdav.url` | url | 1 | 51 (46/5) | 142 | 1 (dep:1) | 0 | 5 (0) | 0/3/0/1/1 | 42 · suspicious | 44 · suspicious | 0.6 | 0 |

**Directory scan** (`scan /tmp/qa_fx --json DIR -o DIR`):

- rc 0, 24.7 s (`--jobs 1`). 52 reports + `summary.json` produced; the console table is sorted by final score, descending.
- Values summed from the per-file reports: passed 4823, hit 195, n/a 10,991, skipped 93, error 0, findings 190.
- `summary.json` contains the finding distribution for each file and is consistent with the per-file reports. But the directory-wide check and finding totals are written neither on the console nor in `summary.json`. This is not a bug (FR-41 only asks for the table) but would be useful for SOAR.

**Observed problems:**

- **Error, timeout, crash:** none in any fixture. All rc 0. `analysis_incomplete` is true for the bomb zip and `tls_overlay_resource.exe`; both are expected (the `compression_ratio` limit and the truncated overlay/resource PE being `parse_failed`, respectively).
- **Type detection:** `sample.ps1_encoded.fixture` (a `powershell.exe -NoProfile -enc ...` line) was typed `text`; the SCR family was not applied (BUG-12; in the WIP SCR-002 now also runs on `text`, but the type is still `text`). All other fixture types match their names.
- **Expected check not firing:**
  - `off/xxe.docx` gave only STR-001 info. The catalog has no separate check for XXE/DTD; parsing it with defusedxml is enough, so this was not counted as a bug.
  - In the `vbs` fixture only SCR-018 low appeared for `sh.Run`. The catalog has no separate ID for VBS command execution (SCR-006 looks at the LOLBin list). Informational note.
- **Absurd scores (base):**
  - `pe/injection_imports.exe`: score 11 and verdict `likely_benign` despite PE-010 high (injection API set). Reason: the import evidence is `inferred`, so confidence becomes `low`; the evidence factor 0.5 combined with the confidence factor 0.6 drops the factor to 0.3. In the example table in 03_AI_SCORING §7.3 the same row has a factor of 0.5 (10 points).
  - The same pattern applies to `net/reflective_loader.exe` (11): NET-002 and NET-004 are `inferred`, so the factor is 0.3.
  - In the WIP the factor was raised to 0.5: injection_imports scores 20 and the verdict becomes `suspicious`. The fix should be committed; that is why no separate BUG number was opened.
  - `gen/png_pe_polyglot.png`: there is a full PE inside the PNG and two high GEN-009 findings, but the score is 18 and the verdict `likely_benign` (WIP: 20, `suspicious`).
- **FPs (base):**
  - GEN-001 medium was produced for the synthetic child names `script0.js` and `objN.js`. 7 fixtures affected: clickfix, onload.svg, smuggling, hta, 3 PDFs (BUG-04).
  - GEN-007 high was produced for every HTA (BUG-05).
  - GEN-017 produced medium on the zip bomb's compressed data (a "UUUU…" run), on RTF `\objdata` hex and on a PDF embedded-file stream (BUG-16).
  - These four are closed in the WIP (WIP column in the table).

---

## 3. Parent/child double reporting (known suspicion)

### 3.1 Contrary to the design

The introduction of catalog §8.7: *"for the same VBA code, a finding is produced only on the `vba_source` artifact (the document level returns `passed`) — so no duplicate finding arises"*. The OFF-002 docstring says the same: *"the document level passes when VBA children exist"*. Catalog §5.1 and §5.3 require a single finding for the same observation.

On base `56e0ad6`/`0dc4a0a`, scanning `autoopen.docm` produced 4 findings:

- F-0001: OFF-001, `.docm`
- F-0002: OFF-002, `.docm`
- F-0003: OFF-001, `vbaProject.bin`
- F-0004: OFF-002, `Module1.vba`

Thanks to score dedup it stayed at 20; F-0003 and F-0004 got 0 points with the note "dedup: counted under …". But `finding_stats.total` was 4 and the high count 2; the second copies also went into the AI payload. This was **contrary to the design**.

### 3.2 Root cause

`src/malscope/checks/off/_common.py:49` (old line):

```python
if any(c.real_type is FileType.VBA_SOURCE for c in ctx.children):
    return []
```

`ctx.children` contains only **direct** children. In an OLE `.doc` the `vba_source` is a direct child, so the rule worked. In an OOXML `.docm`, however, the chain is `docm → word/vbaProject.bin (ole_office) → Module1.vba`; the `vba_source` is a grandchild. The condition is false and lines 51-52 scan the same code again at document level via `OoxmlModel.vba_modules`.

OFF-001 (`off_001_vba_project.py:63-74`) fired separately for both the `.docm` (OOXML part) and `vbaProject.bin` (`ole_office`, `VBA/_VBA_PROJECT`).

### 3.3 Proposed and applied fix

The lead's fix (32d8b17) is the same as my proposal:

- `has_vba_project_child()` also counts the `vbaProject.bin` OLE child as "a VBA child exists" for OOXML.
- OFF-001 returns `passed` in OOXML when such a child exists.
- CMB-001/002 run only on the outermost office document (`has_ancestor_of_group`).

**Verification:**

- `autoopen.docm` now gives 2 findings: OFF-001 @ `vbaProject.bin`, OFF-002 @ `Module1.vba`.
- In a docm with `AutoOpen + Shell + URL + XMLHTTP`, and in a zip containing it, CMB-001 appears once, on the outermost document; OFF-001..004 once each.
- `tests/qa/test_qa_review.py::test_docm_vba_findings_once` and `tests/integration/test_review_regressions.py` pass.

**Remaining risk (minor, no separate BUG opened):** `has_vba_project_child` recognises the file by name (`name_display.endswith("vbaproject.bin")`). In OOXML the VBA part's name is determined by the rels and the content type; if an attacker names the part `word/x.bin`, double reporting comes back. Recommendation: compare the child's `extraction.location.path` with the path of the part with the `vbaProject` content type in `OoxmlModel`.

### 3.4 Other cases of the same class

- The lead's fixes (3)+(4) (db9dfa5) closed parent/child repetitions with the same evidence value:
  - `hidden_loader.iso`: STR-001 and STR-010 suppressed, GEN-009 removed.
  - `ole10native.doc`: GEN-014 suppressed.
  - `smuggling.html`: GEN-017, HTM-002 and STR-001 suppressed.
  - `tls_overlay_resource.exe`: PE-028 and PE-030 suppressed.
- **Still open (BUG-18):** when the evidence value differs, they are not merged.
  - In `smuggling.html`, HTM-001 critical is on both the page (`embedded_data_chars=…`) and `script0.js` (`new Blob(`).
  - In `png_pe_polyglot.png`, GEN-009 high is on both the root (`offset 0x10b`) and `<trailing@67>` (`offset 0xc8`, the same PE).
- A finding suppressed by A4b writes **its own** check_id into `suppressed_by` (e.g. `STR-012` → `STR-012`). A reader of the report cannot answer "who suppressed it". Recommendation: `suppressed_by="member:<artifact_id>"` or a separate `suppression_reason: member_echo` field. Left as a minor recommendation because it needs a schema change.

---

## 4. Check-count consistency

| Check | Result |
|---|---|
| N in the headline = passed + hit (console "N checks" and "N evaluated") | Equal in 52/52 fixtures |
| `not applicable/skipped/error/findings` console = JSON | 52/52 equal |
| JSON `by_artifact` totals = global counters; `check_results` status counts = counters; `hit` pairs = the finding `(check_id, artifact_id)` set (including suppressed, K9) | 52/52 consistent |
| `finding_stats.total` = number of unsuppressed findings; `suppressed` = suppressed; sum of `by_severity` = total | 52/52 consistent |
| MD and HTML summary line = console (`autoopen.docm`, `sample.bat`) | Same text |
| Directory scan: per-file JSON totals (passed 4823, hit 195, n/a 10,991, skipped 93, error 0, findings 190); `summary.json` rows = per-file | Consistent. No aggregate count is written (informational). |
| The same file given twice | Analysed twice; 2 rows in `summary.json`, a single report file written (BUG-17) |

---

## 5. Negative and edge cases

Command: `scan F --no-ai --no-color -q --json R`. Because the user was root, a `chmod 000` file could still be read; the unreadable-file scenario could not be produced in this environment.

| Input | rc | Time | Observation |
|---|---|---|---|
| Empty file (0 B) | 0 | 0.60 s | `unknown`/low, 52 checks, 0 findings, `no_static_evidence`. No GEN-012 or "empty file" note (informational). |
| 1 B (`A`) | 0 | 0.65 s | `text`/medium, 0 findings. |
| 5 MB of `/dev/urandom` | 0 | 1.73 s | `unknown`, GEN-010 low, STR-001 info (IOCs extracted from random data, low FP), score 3. |
| Extension-less MZ (`noext`) | 0 | 0.68 s | `pe_exe`, **no** GEN-001 (BUG-09). |
| RTLO (`invoice\u202Efdp.exe`) | 0 | 0.65 s | GEN-003 high + CMB-004 critical; `invoice\u{202E}fdp.exe` on the console. |
| Name with ANSI (`ansi\e[31mred\e[0m.exe`) | 0 | 0.63 s | Shown on the console as `ansi\x1b[31mred...`. No name finding for control characters (the catalog asks only for bidi/invisible). |
| Unicode name (`çöğüş_文件.pdf`, MZ) | 0 | 0.63 s | `pe_exe`, GEN-001 high, CMB-004 critical. |
| Symlink to a file (argument) | **0** | 0.28 s | No output at all, no report, rc 0 (BUG-01/BUG-03). |
| Symlink in a directory (default) | 0 | — | The symlink was skipped but not listed (BUG-03). |
| Symlink in a directory + `--follow-symlinks` | **3** | — | `root_open_failed: Too many levels of symbolic links` (BUG-02). |
| Non-existent path | **0** | 0.21 s | No output at all, rc 0 (BUG-01). |
| `--max-files 1`, 3 files | 0 | — | 1 file scanned; the cut is not mentioned anywhere (BUG-14). |
| Directory with 50 files, `--jobs 4` | 0 | 15 s | 50 reports + summary. |
| The same file twice | 0 | — | 2 analyses, 2 rows in the summary (BUG-17). |
| Overwriting an existing report file | 0 | — | Works (`0600`). |
| 5 MB of `a…a` text | 0 | 23.9 s | STR-004 timed out after 13.5 s; the worker became dirty and STR-005..026 (21 checks) became `skipped:timeout` (BUG-06). |
| Truncated OLE (300 B) | 0 | — | 16 checks `parse_failed`, **no** GEN-012 (BUG-07). |
| 408-mutation fuzz | 0 | 155 s (`--jobs 4`) | 0 error, 0 crash, 81 `analysis_incomplete`. 408 inputs produced 407 reports; two mutations had the same sha. |

---

## 6. AI path

| Scenario | Command | Result |
|---|---|---|
| Mock + key | `MALSCOPE_AI_API_KEY=dummy scan ps1 --config mock.toml` | rc 0. `final_score_source=ai`, AI 70, `status=ok`, `provider=mock`, `payload_bytes=2722`, payload sha256 written. The console shows the "AI rationale (model output; not verified)" label and the rationale text. |
| Mock, no key | `--config mock.toml` | rc 0. `ai/ok`; matches the docs ("mock needs no key"). |
| Default, no key | `scan ps1` | rc 0. `WARNING ... AI not used: no_api_key` on stderr. The score line says "MALSCOPE_AI_API_KEY is not set; deterministic score used". Not silent; matches PRD S-01. |
| `--ai`, no key | `scan ps1 --ai` | rc 0. `deterministic_fallback / disabled / no_api_key`. |
| `--ai --no-ai` | | rc 2, argparse error. Correct. |
| Broken TOML | `--config broken.toml` | rc 2: "invalid TOML (Expected ']' …)". |
| Unknown key | `[ai] bogus=1` | rc 2: "unknown key 'ai[.]bogus'". The key name is defanged like a domain (same root cause as BUG-13). |
| API key in config | `[ai] api_key="sk-ant-SECRET123"` | rc 2: "secret-like key 'ai.api_key' is not allowed …". The value is not written to the output. |
| Key leakage | `MALSCOPE_AI_API_KEY=sk-ant-QA-SECRET-XYZ ... -vv --json --md --html --debug-ai-payload` | The value appears in none of the outputs. | <!-- secret-scan: allow -->
| `config show` | | No such command; argparse "invalid choice" (BUG-15). |

---

## 7. Performance

Measured with `--no-ai`. The environment is not the reference machine. Times are wall-clock including CLI start-up.

| Scenario | Time | Peak RSS (child) | Target | Note |
|---|---|---|---|---|
| 52 fixtures, one by one | 0.60–0.81 s (avg. 0.64 s) | — | — | The slowest is `tls_overlay_resource.exe` (0.81 s). Up to 1.4 s in the first round (cold cache). |
| `arc/bomb_20mb.zip` | 0.70–1.54 s | 32 MB | — | ARC-005 high |
| 1 GiB bomb (1.04 MB zip) | **11.27 s** | 39 MB | AC-17: ≤ 10 s, < 500 MB | Memory fine, time exceeded. STR-004 alone 6.8 s (BUG-06). |
| 1 MB PE | 2.45 s | 47 MB | ≤ 3 s | OK |
| 10 MB PE (random overlay) | **10.82 s** | 129 MB | ≤ 10 s | Marginally over. GEN-010/011 take about 0.7–0.8 s each and run on two artifacts (root + overlay). |
| Directory, 52 files, `--jobs 1` | 24.7 s | — | — | |
| Directory, 50 files, `--jobs 4` | 15 s | — | 1000 files ≤ 10 min | Estimated 5 min; OK |
| 408 fuzz files, `--jobs 4` | 155 s | — | — | |
| 5 MB single-letter text | 23.9 s | 386 MB | 10 s per check | STR-004 timeout (BUG-06) |

---

## 8. Bug list

Severity definitions: **blocker** stops the release; **major** a security/correctness gap or an AC violation; **minor** cosmetic, an edge case or a documentation mismatch.

"Status" column: **Open** = still present in the current working tree. **Closed in WIP** = passes with an uncommitted lead change; the regression test is green, awaiting commit.

| ID | Severity | Title | Status |
|---|---|---|---|
| BUG-01 | major | A non-existent or unreadable path is silently swallowed, rc 0 | Open |
| BUG-06 | major | The STR-004 regex is slow on a single-letter run; 5 MB of padding blinds 21 STR checks | Open |
| BUG-07 | major | With lazily parsed models (OFF/RTF/LNK …), no GEN-012 is produced on `parse_failed` | Open |
| BUG-08 | major | `--fail-on high` does not give exit 10 on a file with a high finding (AC-25) | Open |
| BUG-18 | major | The same observation on parent and child with different evidence values (HTM-001 critical ×2, GEN-009 ×2) | Open |
| BUG-04 | major | GEN-001 FP for synthetic child names (`script0.js`, `objN.js`) | Closed in WIP |
| BUG-05 | major | GEN-007 high on every HTA (its own `<hta:application` signature) | Closed in WIP |
| BUG-02 | minor | `--follow-symlinks` gives `root_open_failed` (exit 3) on file symlinks | Open |
| BUG-03 | minor | Skipped targets (symlink, special file, unreadable) are not reported (FR-05) | Open |
| BUG-09 | minor | No GEN-001 for an extension-less MZ (AC-02 contradicts catalog §8.1) | Open |
| BUG-10 | minor | A Java class is typed as `jar`; 29 checks `parse_failed`, coverage 40% | Open |
| BUG-11 | minor | ZIP subtypes: ODF, VSIX, NuGet not recognised (AC-03) | Open |
| BUG-12 | minor | A one-line `powershell -enc` is typed `text`; SCR-002 does not run | Closed in WIP (type still `text`) |
| BUG-13 | minor | File and key names are defanged like domains (`Module1[.]vba`, `unc[.]scf`, `ai[.]bogus`); inside an MD code span the `\[.\]` and `\>` escapes show raw | Open |
| BUG-14 | minor | The `--max-files` cut is not reported (FR-01) | Open |
| BUG-15 | minor | There is no `malscope config show` (FR-42, AC-27) | Open |
| BUG-16 | minor | GEN-017 FP: zip bomb compressed data, RTF `\objdata` hex, PDF embedded file | Closed in WIP |
| BUG-17 | minor | The same target given twice is analysed twice and appears twice in the summary | Open |
| BUG-19 | minor (docs) | The skip sub-reason is `dependency_missing` in the PRD/catalog and `missing_dependency` in the code and user docs | Open |

### BUG-01: A non-existent or unreadable path is silently swallowed (major)

- **Step:** `malscope scan /tmp/does/not/exist --no-ai` and also `malscope scan link.exe` (a symlink argument).
- **Expected:** the target and the reason on stderr; exit 3 (FR-43: "at least one target could not be analysed") or 2.
- **Observed:** stdout and stderr empty, **exit 0**. CI/SOAR interprets this as "scanned, nothing found".
- **Root cause:**
  - `pipeline/intake.py:132-136`: `add_path` records the `lstat` error as `self._skip(path, "unreadable: …")`.
  - `orchestrator.py:461-466`: `BatchResult.skipped` is filled.
  - `cli/commands/scan.py:136-137` (`_call_orchestrator`): only `result.failures` is read; `result.skipped` and `files_truncated` are never used.
- **Recommendation:**
  - The CLI should count `skipped` records for paths given as arguments as `failed` and give exit 3.
  - Write files skipped inside directories to the console and to `summary.json` as `skipped: [{name, reason}]`.
- **Test:** `test_nonexistent_path_is_an_error` (xfail).

### BUG-06: The STR-004 regex is slow on a single-letter run (major, security)

- **Step:** `python -c "open('a.txt','w').write('a'*5_000_000)"`, then `scan a.txt --no-ai --json r.json`.
- **Expected:** time per check ≪ 10 s; the checks complete.
- **Observed:**
  - STR-004 becomes `skipped:timeout` after 13.5 s. The worker is considered "dirty" (§12.3 L2) and STR-005..STR-026 (21 checks) are written as `skipped:timeout`.
  - Total time 23.9 s; `analysis_incomplete=true`.
  - STR-004 also takes 6.8 s on the 1 GiB bomb zip.
  - By prepending a few MB of letters to a script, an attacker can blind checks such as STR-007 (prompt injection), STR-012 (hidden PowerShell), STR-013/016.
- **Root cause:** `checks/str/_patterns.py:51-61` `IOC_LEGIT_ABUSE_01`. The pattern is unanchored; with `IGNORECASE`, the alternatives `[a-z0-9-]{1,63}\.workers\.dev`, `…\.pages\.dev`, `…\.r2\.dev` and `[a-z0-9-]{1,63}\.ipfs\.…` advance up to 63 characters at every position and backtrack. Cost n × 63 × number of alternatives.
- **Recommendation:**
  - First use a fixed literal pre-filter: `str.find` or Aho-Corasick on `workers.dev`, `pages.dev` etc., and apply the regex only to the match window.
  - Or anchor the pattern at the label start: `(?<![a-z0-9-])[a-z0-9-]{1,63}\.(?:workers|pages|r2)\.dev`.
  - Add a 1 MB `a`/`U` ReDoS budget test to `tests/unit/pipeline/test_regexes.py` (every regex < 200 ms).
  - Additional recommendation: in the "dirty worker" case only the affected check should time out; the remaining checks should be resumed. Architecture §12.3 skips the rest, which lets one slow regex take down the whole family. Note for the architecture team.
- **Test:** `test_letter_padding_does_not_time_out_str_checks` (xfail).

### BUG-07: No GEN-012 for lazily parsed models (major, FR-22 / AC-20)

- **Step:** `head -c 300 autoopen.doc > t.doc`, then `scan t.doc --no-ai --json r.json`.
- **Expected:** the OFF-* checks become `skipped:parse_failed` and, **in addition**, a GEN-012 "corrupt or truncated" finding is produced.
- **Observed:** 16 checks `parse_failed`, GEN-012 `passed`, 0 findings. `analysis_incomplete=true` but no finding visible to the user.
- **Root cause:**
  - `pipeline/engine.py:143-150` `required_models()` preloads only the `spec.models` declarations.
  - The OFF, RTF, LNK, PDF etc. (WP-4) checks request the model lazily with `cm.require(ctx, OLE)`; they have no `models=` declaration (e.g. `off_001_vba_project.py:25-39`).
  - `walker.py:338` puts `parse_errors={**provider.parse_errors, …}` into the features as a **copy**. When GEN-012 runs (alphabetically before OFF), the OLE has not been parsed yet.
- **Recommendation:**
  - Always preload the primary model of the artifact type (OLE, OOXML, RTF, PDF, LNK, ARCHIVE) in the analyze phase.
  - Or add `models=(OLE,)` etc. declarations to the WP-4 checks and enforce in CI the rule "a check that uses `cm.require` must declare `models=`".
- **Test:** `test_corrupt_ole_produces_gen012` (xfail).

### BUG-08: `--fail-on high` does not give exit 10 on a file with a high finding (major, AC-25 FAIL)

- **Step:** `scan traversal.zip --no-ai -q --fail-on high` (ARC-001 high, final score 15).
- **Expected (PRD AC-25):** "exit 10 on the fixture with a high finding, exit 0 on the fixture with only medium findings".
- **Observed:** exit 0. `cli/commands/scan.py:167-170` evaluates the threshold on `r.scoring.risk_level` (the final score band). The user docs (`cli-reference.md`: "final risk level") match the code, not the PRD.
- **Recommendation:**
  - To match the PRD: return 10 if `max(severity) ≥ threshold` among counted (unsuppressed) findings **or** `risk_level ≥ threshold`.
  - Or update the PRD/AC and add a separate `--fail-on-finding SEV`. The decision belongs to the product owner.
- **Test:** `test_fail_on_high_with_high_finding` (xfail).

### BUG-18: The same observation on parent and child with different evidence values (major)

- **Step:** `scan htm/smuggling.html`; `scan gen/png_pe_polyglot.png`.
- **Expected:** one finding per observation (catalog §5.1/§5.3; the purpose of lead fix 4).
- **Observed:**
  - HTM-001 critical on both `smuggling.html` (evidence `embedded_data_chars=12006 at offset 79`) and `script0.js` (`new Blob(`).
  - GEN-009 high on both the PNG root (`pe signature at offset 0x10b`) and the `<trailing@67>` child (`offset 0xc8`): the same PE, with the offset relative to the child.
  - The score counts it once thanks to dedup, but `finding_stats` and the AI payload are inflated.
- **Root cause:** `pipeline/aggregate.py:301-341` (A4b) looks only at equality of the **normalised evidence value**. Values containing an offset (`… at offset 0x…`) and different wordings never match. The HTM family also scans inline scripts at page level (`checks/htm/*`), while the `html_script` child is also subject to HTM-001 (`applies_to` html, html_script, svg).
- **Recommendation:**
  - (a) At page level, HTM checks should skip regions that have an `html_script` child (a `has_script_children` similar to the `has_vba_project_child` pattern in OFF).
  - (b) Convert GEN-009 and GEN-007 evidence into parent coordinates using the child's `extraction.location.offset` before comparing, or move the offset out of the evidence value into a separate field (`value="pe signature"`, `offset=…`).
- **Test:** `test_smuggling_reported_once_parent_or_script_child` (xfail).

### BUG-04: GEN-001 FP on synthetic child names (major) — closed in WIP

- **Step:** `scan htm/clickfix.html` (also onload.svg, smuggling.html, sample.hta, openaction_js.pdf, obfuscated_names.pdf).
- **Expected:** names invented by the pipeline are not a "claimed type"; GEN-001 should not run.
- **Observed (base):** GEN-001 medium for `script0.js` (`html_script`) and `obj1.js` (`pdf_js`), "claimed=.js, real=html_script". Adds +8 points to the delivery category. Even a VBScript block gets a `.js` name.
- **Root cause:**
  - `extractors/textual.py:93` `name_raw=f"script{i}.js"`, `extractors/binary.py:182` `f"obj{obj_id}.js"`.
  - `checks/gen/_names.py:62-71` `raw_name()` returns these names as if they were attacker names.
  - `gen_001_extension_mismatch.py:143` compares the extension.
- **Recommendation:** keep a "name is synthetic" marker on `ExtractionRecord` and have GEN-001..006 return `passed` on synthetic names. The WIP does this (`extractors/_base.py`, `core/models.py`, `gen/_names.py`). **It should be committed.**
- **Test:** `test_no_ext_mismatch_on_synthetic_child_names` (green).

### BUG-05: GEN-007 high on every HTA (major) — closed in WIP

- **Observed (base):** `sample.hta.fixture` (type `hta`): GEN-007 high, "hta signature at offset 0xc". `<hta:application>` is the HTA's own marker; in every legitimate HTA it is at an offset > 0. Score +15, verdict `suspicious`.
- **Root cause:** `checks/gen/gen_007_polyglot.py:60-62` `scan_signatures` does not exclude the primary type's own signature kind (`_embedded.py:157-178` has exceptions only for zip/ole/pdf).
- **Recommendation:** skip if `kind_of_type(ctx.real_type) == sig.kind`. Solved in the WIP (hta now gives only SCR-019 and GEN-006).
- **Test:** `test_hta_is_not_a_polyglot_of_itself` (green).

### BUG-02: `--follow-symlinks` fails on file symlinks (minor)

- **Step:** put a file symlink in a directory and run `scan DIR --follow-symlinks`.
- **Observed:** "root_open_failed: cannot open target: Too many levels of symbolic links", exit 3.
- **Root cause:**
  - In `pipeline/intake.py:138-149`, after the decision to follow, `describe_target(path, st)` still carries the **symlink path**.
  - The worker in `intake.py:40-46` opens it with `O_NOFOLLOW` and gets ELOOP.
- **Recommendation:** when following, use `Target.path = os.path.realpath(path)`; keep the symlink name as the display name. See also BUG-01 (a symlink given as an argument is silently skipped).
- **Test:** `test_follow_symlinks_scans_linked_file` (xfail).

### BUG-03: Skipped targets are not reported (minor, FR-05 / AC-01)

- **Observed:** a symlink, FIFO or unreadable file in a directory does not appear on the console, in the JSON or in the summary.
- **Root cause:** same as BUG-01 (`cli/commands/scan.py:136-137`).
- **Recommendation:** a line "Skipped: N (symlink 2, fifo 1 …)" on the console and `skipped[]` in `summary.json`.
- **Test:** `test_skipped_symlink_is_listed` (xfail).

### BUG-09: No GEN-001 for an extension-less MZ (minor; specification conflict)

- **Observed:** the `noext` file is typed `pe_exe`, GEN-001 `passed`.
- **Source:** catalog §8.1 GEN-001 says "extension-less files … become `passed`"; PRD AC-02 says "in all three … a mismatch finding (high)". The code follows the catalog.
- **Recommendation:** a product decision is needed. Either update the AC-02 text or have GEN-001 produce medium/high for "extension-less executable".
- **Test:** `test_no_ext_on_extensionless_pe` (xfail).

### BUG-10: A Java class is typed as `jar` (minor)

- **Step:** `CA FE BA BE 00 00 00 34` + 40 zero bytes.
- **Observed:** `real_type=jar`, `subtype=java_class`. 29 checks that need the ARCHIVE and TEXT models become `parse_failed` (ARC-009, GEN-016/017/023, STR-001 …). GEN-012 low appears, coverage 40%, `analysis_incomplete`.
- **Root cause:** type detection (`analyzers/typedetect`) distinguishes CAFEBABE + major version ≥ 45, but maps the real type to the zip family (`jar`).
- **Recommendation:** use a separate FileType for `java_class` (or `unknown/java_class`); do not apply the ZIP/ARCHIVE analyzers.
- **Test:** `test_java_class_is_not_a_jar` (xfail).

### BUG-11: ZIP subtypes ODF, VSIX, NuGet not recognised (minor, AC-03)

- **Observed:**
  - A package with `mimetype=application/vnd.oasis.opendocument.text`: `zip/None`.
  - `extension.vsixmanifest` + `[Content_Types].xml`: `ooxml/ooxml`.
  - `*.nuspec` + `[Content_Types].xml`: `ooxml/ooxml`.
  - Because VSIX and NuGet count as OOXML, the OFF family is applied to them.
- **Recommendation:** add the distinguishing entries from the CL §3.3.2 table to the `analyzers/typedetect` ZIP subtype table; `[Content_Types].xml` alone should not be enough for OOXML (look for a `word/`, `xl/`, `ppt/` root).
- **Test:** `test_zip_subtypes_odf_vsix_nuget` (xfail).

### BUG-12: A one-line `powershell -enc` text is typed `text` (minor) — partly closed in WIP

- **Observed (base):** `sample.ps1_encoded.fixture` was typed `text`. SCR-002 (EncodedCommand, high) did not run because `text` is not in its `applies_to`; only STR-012 and GEN-017 appeared.
- **WIP:** SCR-002/003/004/005/008 now also run on `text`, and SCR-002 produces high. The type is still `text`; the FR-08 heuristic could have suggested `cmdline` or `ps1`.
- **Test:** `test_encoded_powershell_cmdline_gets_script_checks` (green).

### BUG-13: File and key names are defanged like domains (minor)

- **Observed:**
  - `Module1[.]vba` on the console, `sample[.]ps1[.]fixture` and `unc[.]scf` in the summary table, `'ai[.]bogus'` in a config error.
  - In MD, inside a code span: `` `autoopen.docm \> word/vbaProject.bin \> Module1\[.\]vba` ``: backslash escapes are not processed inside CommonMark code spans, so the backslashes show raw to the reader.
- **Root cause:** human-output escaping (the default `for_terminal(..., defang_iocs=True)`) applies the domain regex to file and key names as well. The Markdown reporter applies Markdown escaping inside code spans.
- **Recommendation:** defang only in IOC fields; use `defang_iocs=False` for `name_display`, artifact paths and config keys. Inside code spans adjust the backtick count instead of escaping with backslashes.
- **Test:** `test_file_names_are_not_defanged_as_domains` (xfail).

### BUG-14: The `--max-files` cut is not reported (minor, FR-01)

- **Observed:** in a 3-file directory with `--max-files 1`, 1 file is scanned; the output says "1 file analysed, 0 failed" and does not mention the cut.
- **Root cause:** `BatchResult.files_truncated` is not used in the CLI (`cli/commands/scan.py:136-137`).
- **Recommendation:** add a warning line and write `truncated: true` in `summary.json`.
- **Test:** `test_max_files_truncation_is_reported` (xfail).

### BUG-15: There is no `malscope config show` (minor, FR-42 / AC-27)

- **Observed:** `invalid choice: 'config'`. `cli-reference.md` does not list the command either; the PRD requires it.
- **Recommendation:** add the command (with secrets masked) or remove it from the PRD.
- **Test:** `test_config_show_command_exists` (xfail).

### BUG-16: GEN-017 FPs (minor) — closed in WIP

- **Observed (base):**
  - `bomb_20mb.zip`: "b64 blob (12299 chars) decodes via b64 to data"; the compressed "UUUU…" data is taken for base64.
  - `equation.rtf` and `ole2link.rtf`: the `\objdata` hex counts as a "decoded blob"; double reporting with RTF-001.
  - `embedded.pdf`: the PDF stream counts as a "decoded child".
  - All medium and adding points.
- **Root cause:** `checks/gen/gen_017_decoded_blob.py:178` counts every child in `ctx.children` with `is_decoded`, and long base64-alphabet runs in the string view of binary files.
- **WIP:** GEN-017 no longer appears on these three fixtures.
- **Test:** `test_rtf_objdata_hex_is_not_gen017` (green).

### BUG-17: The same target given twice is analysed twice (minor)

- **Step:** `scan a.exe a.exe`.
- **Observed:** 2 analyses, 2 rows with the same sha256 in `summary.json`, a single report file.
- **Recommendation:** de-duplicate in `collect_targets` by real path (or dev+inode). The root-level counterpart of FR-13.
- **Test:** `test_same_file_twice_is_scanned_once` (xfail).

### BUG-19: Skip sub-reason naming mismatch (minor, documentation)

- **Observed:** PRD FR-18 and catalog §4.1 say `dependency_missing`; the code, the JSON and `reading-reports.md` say `missing_dependency`. The schema is consistent with the code.
- **Recommendation:** fix the PRD and catalog text to `missing_dependency`. Changing the code would break the JSON schema.

---

## 9. New regression tests

`tests/qa/test_qa_review.py`:

- The CLI is run in-process (`malscope.cli.main`). Subprocess was not used because of project rule SEC-34.
- Fixtures are generated inside the tests with the builders; ruff check and format are clean.
- **Green (7):**
  - `test_docm_vba_findings_once` (lead fix 1)
  - `test_console_count_equals_json`
  - `test_extension_mismatch_pdf_and_jpg`
  - the BUG-04, BUG-05, BUG-12, BUG-16 regressions (pass with the WIP; turn red if the WIP is reverted)
- **xfail strict (14):** BUG-01, 02, 03, 06, 07, 08, 09, 10, 11, 13, 14, 15, 17, 18. When a bug is fixed the test becomes XPASS and, because it is strict, turns red; at that point the mark should be removed.
- Runtime about 32 s (`python -m pytest tests/qa -q`).

### 9.1 State of the working tree while the report was written

At the close of the report the full suite was run again: **11 failed, 1121 passed, 32 xfailed**. The lead was making uncommitted changes in more than 40 files at the time (STR/HTM patterns, catalog, GEN-009, ARC-005 …). Breakages caused by these changes:

- `test_wp3_redos[IOC_LEGIT_ABUSE_01]`: the same pattern as BUG-06. The lead's change altered the pattern and the ReDoS test is red.
- `test_htm009`
- `test_wp4_catalog_contract` (2 tests)
- `test_str001_*` (2 tests)
- `test_review_regressions::test_iso_member_pe_is_not_embedded`
- `test_schema_snapshot_matches_docs`
- `test_catalog_parse_and_sync_real_catalog`
- `tests/qa::test_smuggling_reported_once_parent_or_script_child`: XPASS. The HTM-001 change may close the HTML part of BUG-18. The GEN-009/PNG part must be verified separately.

These breakages are an intermediate state of ongoing work and were not counted as BUGs. Before the WIP is committed, **the full suite and `tests/qa` must be green**. If BUG-18 is closed, the xfail mark should be removed.

## 10. Recommendations (in priority order)

1. Commit the WIP changes (BUG-04/05/12/16 and the `inferred` factor) with their tests.
2. BUG-06 (regex DoS) and BUG-01 (silent exit 0): the two most critical issues for a security tool.
3. BUG-07 (GEN-012 invisibility) and BUG-18 (residual double reporting).
4. A product decision for BUG-08: the `--fail-on` semantics must be aligned between the PRD and the docs.
5. Add to CI:
   - An integration test that scans all fixtures and compares them with an "expected check set" manifest. The table in this report can serve as a draft.
   - A 1 MB single-character budget test for every regex.
   - A job with hypothesis and pytest-cov installed (for AC-20 and AC-29).
