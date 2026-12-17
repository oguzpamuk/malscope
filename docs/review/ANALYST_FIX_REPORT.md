# Analyst review fix report (det-v1.1.0)

> **Source:** `docs/review/ANALYST_REVIEW.md` (ANL-xx, S1–S9) · **Date:** 2026-11-02
> **Method:** `python tests/fixtures/build_calibration.py --out DIR` and `python tests/fixtures/build_fixtures.py --out DIR`, then `PYTHONPATH=src python -m malscope scan DIR --no-ai -q --json OUT`. The "before" column is a scan of the tree before the fixes (det-v1.0.0); the "after" column is the code delivered with this report (det-v1.1.0).
> **Note:** Another agent was fixing other review findings in the same tree at the same time. The numbers in this report are consistent only with the changes of this work; shared files were edited in a targeted way.

## 1. Summary

* **FPs in benign scenarios (score ≥ 20):** 3/13 (23%) → **1/13 (8%)**. The only remaining file is `team_macro.xlsm` (Workbook_Open macro, 28). Per review §3c this is acceptable: an auto-exec macro in an e-mail attachment should always be reviewed.
* **Meaningless findings in benign scenarios:** 5 of 12 risk findings → 0 of 10 risk findings. The remaining findings are real observations (PE-028 unsigned, OFF-017 hidden sheet, HTM-009 external MSI link, SCR-004 `Invoke-WebRequest` downloading an MSI …). Average score 8.6 → 5.6.
* **Malicious chains (≥ 70):** 7/10 → **9/10**. `stager.ps1` 0 → 70 (ANL-03). `invoice_openaction.pdf` now reaches 70 through **CMB-011 critical** rather than through an FP (ANL-13/S6). `xlm_autoopen.xls` stays at 28: BIFF8 formulas are not decompiled, so S7's critical condition (an EXEC/CALL/REGISTER formula) cannot be observed in this file. The variant with formulas gets critical at model level (there is a test).
* **Score model:** `weights.toml` is now `det-v1.1.0`. S1–S5 and S9 applied. Category caps and default severity points unchanged.

## 2. Calibration: before / after

### 2.1 Benign scenarios (expected < 20)

| Scenario | Before | After | Findings (after) | Fix that made the difference |
|---|---|---|---|---|
| `release_notes.txt` | 0 no_static_evidence | 0 no_static_evidence | — | — |
| `q3_report.pdf` | 8 | 8 | PDF-005 | — |
| `letter.docx` | 3 | 3 | OFF-011 | — |
| `budget.xlsx` | 8 | 8 | OFF-017 | — |
| `atlashelper.exe` | 5 | 5 | PE-028 | — |
| `report_bundle.zip` | 0 | 0 | — | — |
| `index.html` | **23 suspicious** | **8 likely_benign** | HTM-009 (external `.msi` link) | ANL-02 (no GEN-001 on `script0.js`), ANL-08 (no CDN `<script src>`) |
| `maintenance.ps1` | **27 suspicious** | **10 likely_benign** | SCR-004 | ANL-07 (no SCR-011), S3 (medium ≤ 10) |
| `install.bat` | 0 | 0 | — | — |
| `tiny-utils.min.js` | 0 | 0 | — | `.js` is now recognised as JS (ANL-03); the `setTimeout(function…)` FP fixed |
| `summary_with_picture.rtf` | 15 | **0** | — | ANL-06 (`\pict` hex is not counted as a blob) |
| `word_shortcut.lnk` | 3 | 3 | GEN-006 | — |
| `team_macro.xlsm` | 20 suspicious | 28 suspicious | OFF-002 20, OFF-001 8 | S1/S2 (OFF-002 full 20 points) |

| Metric | Before | After |
|---|---|---|
| Benign files scoring ≥ 20 | 3/13 (23%) | 1/13 (8%) |
| Definite FPs (excluding the auto-exec macro) | 2/13 (15%) | **0/13 (0%)** |
| Meaningless risk findings | 5/12 (42%) | 0/10 (0%) |
| Average score | 8.6 | 5.6 |

### 2.2 Malicious chains (expected ≥ 70)

| Scenario | Before | After | Floor / largest contribution (after) | Note |
|---|---|---|---|---|
| `invoice_macro.docm` | 70 | 70 | CMB-001 (critical) | OFF-003/004 now 20 instead of 11.9 (S1/S2) |
| `invoice_macro.doc` | 70 | 70 | CMB-001 | same |
| `Invoice.pdf.lnk` | 80 | 80 | CMB-005, SCR-005 | STR-012 suppressed by SCR-007 |
| `invoice_iso_loader.iso` | 83 | 71 | CMB-003 | PE-019 medium 20 → 10, LNK-004 medium 15 → 10 (S3) |
| `invoice_smuggling.html` | 83 | 78 | CMB-005, HTM-001 | no GEN-001 FP and no duplicate HTM-001 (ANL-02/11) |
| `invoice_openaction.pdf` | 70 (via an FP) | **70 (CMB-011)** | CMB-011 critical | no GEN-001 `obj1.js` and GEN-017 `flatedecode` FPs (ANL-02/06) |
| `invoice_equation.rtf` | 70 | 70 | OFF-014 critical | OFF-014 a single finding (RTF), no GEN-017 `\objdata` FP |
| `invoice_double_ext.zip` | 70 | 70 | CMB-004 | — |
| `xlm_autoopen.xls` | 28 | 28 | OFF-008 high | no BIFF formulas → S7 critical cannot apply (§4) |
| `stager.ps1` | **0 no_static_evidence** | **70 malicious** | SCR-005 critical | ANL-03 (extension +2 → `ps1`) |

### 2.3 Fixture set (52 files): changed rows

| Fixture | Before | After | Why |
|---|---|---|---|
| `autoopen.doc` / `.docm` | 20 | 28 | S1/S2: OFF-002 = 20 (review expected 28) |
| `bomb_20mb.zip` | 30 | 20 | ANL-06: deflate data is not a blob |
| `embedded.pdf` | 53 | 33 | no GEN-017 PDF stream-filter FP; GEN-001 medium 15 → 10 |
| `encrypted.doc` | 15 likely_benign | **10 inconclusive** | ANL-10: dependent OFF checks `skipped:encrypted`, confidence low |
| `hidden_loader.iso` | 76 | 71 | S3 and ANL-18 (STR-010 suppressed by LNK-004) |
| `injection_imports.exe` | 11 likely_benign | **20 suspicious** | S1 (inferred 0.30 → 0.50) + S4 high floor |
| `png_pe_polyglot.png` | 18 likely_benign | **20 suspicious** | S4. GEN-009 a single finding (on the child `<trailing@67>`) |
| `traversal.zip` | 15 likely_benign | **20 suspicious** | S9 (`archive_exploit` = 20) |
| `reflective_loader.exe` | 11 | 24 | ANL-24 (`SmtpClient` MemberRef + password literal added to the fixture; NET-006 fires) |
| `rwx_preload.so` | 25 | 35 | S8 (ELF-004 `score_points = 20`) + S1 |
| `sample.hta.fixture` | 35 | 8 | ANL-09 (no GEN-007), ANL-02 (no GEN-001) |
| `sample.ps1_encoded.fixture` | 24 | 30 | ANL-03: SCR-002 runs on the `text` type |
| `sample.sct.fixture` | 12 | 20 | S4 (SCR-020 high) |
| `sample.vbs.fixture` | 2 | 3 | ANL-19: `sh.run` is no longer an IOC |
| `smuggling.html` | 86 | 70 | ANL-11: HTM-001/002 and GEN-017 a single finding; no GEN-001 FP |
| `onload.svg` / `openaction_js.pdf` / `obfuscated_names.pdf` | 26 / 35 / 45 | 20 / 20 / 38 | ANL-02 (GEN-001 synthetic name) |
| `phish.html` | 30 | 20 | S3 (HTM-004 medium 20 → 10) |
| `follina.docx` / `unc.scf` / `webdav.url` / `webdav.library-ms` | 70 / 23 / 42 / 27 | 70 / 20 / 33 / 20 | ANL-18: STR-009/010 suppressed by the specific check |
| `clickfix.html` | 70 (2 critical) | 70 (1 critical) | ANL-11: `floor_reason` unique, page level keeps only the lure text (high) |

No malicious fixture lost its verdict. The `likely_benign` → `suspicious` transitions go in the direction the review expected (§5.4).

## 3. Fixed findings

| ANL | Fix | Main files | Regression test |
|---|---|---|---|
| ANL-01 / S1 | `Finding.confidence_source` (`explicit`/`derived`). The confidence factor applies only to explicit confidence. `Contribution.evidence_factor/confidence_factor` | `core/models.py`, `pipeline/aggregate.py`, `scoring/deterministic.py` | `tests/unit/scoring/test_det_v110.py`, `tests/unit/pipeline/test_aggregate_analyst_review.py` |
| ANL-02 | `ExtractionRecord.name_synthetic`. GEN-001..006 return `not_applicable` on synthetic names | `extractors/_base.py`, `extractors/{binary,textual,office}.py`, `checks/gen/_names.py`, `gen_00[1-6]` | `tests/checks/gen/test_gen_analyst_review.py`, integration |
| ANL-03 | Extension +2 (if there is at least 1 indicator). SCR-002/003/004/005/008 and the script analyzer also cover the `text` type. The `setTimeout(function…)` FP closed | `analyzers/typedetect/script_lang.py`, `analyzers/script.py`, `checks/scr/*`, `checks/scr/_patterns.py` | `tests/checks/scr/test_scr_analyst_review.py`, integration (`stager.ps1`) |
| ANL-04 / S3 | `[severity_cap]` medium 10 / low 5 (`rule_ref` and `score_points`; config overrides excluded) | `scoring/deterministic.py`, `weights.toml` | `test_det_v110.py` |
| ANL-05 / S4, S9 | `[floors] high = 20`. Applied only when it raises the score, and a single finding is written to `floor_reason`. Not applied when there is a trust signal. ARC-001 `rule_ref archive_exploit = 20` | `deterministic.py`, `weights.toml`, `arc_001` | `test_det_v110.py`, integration (`traversal`) |
| ANL-06 | GEN-017: excludes RTF `\objdata`/`\pict`/`\bin`, binary containers, `data` results and native decoder children (rtf_objects, pdf_*). Medium title "Long encoded blob decoded" | `checks/gen/gen_017_decoded_blob.py` | `test_gen_analyst_review.py`, integration |
| ANL-07 | SCR-011 (e): requires ≥ 3 letters deviating from the canonical/lower/upper spelling | `checks/scr/scr_011_string_obfuscation.py` | `test_scr_analyst_review.py`, integration |
| ANL-08 | `HtmlModel.nav_links`. HTM-009 counts only `<a/area href>`, `<form action>`, `<iframe/embed/object>` targets. `.js` counts only with `download`. Catalog corrected | `core/parsed.py`, `analyzers/html.py`, `htm_009` | `test_scr_analyst_review.py`, `test_htm_checks.py` |
| ANL-09 | GEN-007: the `hta` signature is skipped in HTA/HTML | `checks/gen/_embedded.py` | `test_gen_analyst_review.py`, integration |
| ANL-10 | `office_model()` returns `SkipCheck(encrypted)` on encrypted, undecrypted OLE (except OFF-016). With an `encrypted` skip or CMB-010, if the band is `likely_benign` the verdict becomes `inconclusive` with confidence `low` | `checks/off/_common.py`, `off_016`, `deterministic.py` | `test_off_analyst_review.py`, `test_det_v110.py`, integration |
| ANL-11 | The lead's A4b "member echo" step already handled the GEN-017, HTM-002, GEN-014 and ISO STR duplicates. **Cases it did not handle:** HTM-001 (the evidence carried a relative offset `… at offset N` → the value was made offset-free), HTM-003 (only the lure text stays at page level; if the escalating evidence moved to the child, the page finding returns to its base severity), OFF-014 (the RTF object and the extracted OLE child wrote different values → check-level rule), GEN-009 (relative offset → the inside of the child range is excluded on the parent). The echo now writes the member's **F-ID** into `suppressed_by` instead of the check ID. A suppressed member still counts as the owner of the observation. `floor_reason` is unique per check | `pipeline/aggregate.py`, `htm_001`, `off_014`, `gen_009`, `deterministic.py` | `test_aggregate_analyst_review.py`, `test_off_analyst_review.py`, `test_gen_analyst_review.py`, integration. The QA BUG-18 xfail became XPASS and the mark was removed |
| ANL-13 / S6 | New **CMB-011** "PDF auto action launches an embedded executable" (critical, `autoexec_doc`). Added to the catalog under §8.20 | `correlation/cmb_011_pdf_autolaunch_executable.py`, catalog | `tests/correlation/test_cmb011.py`, integration |
| ANL-15 / S2 | Evidence from parsed code (script group, `html_script`, `pdf_js`, `vba_source`) is `static-code` | `checks/scr/_common.py` (`CODE_TYPES`), `checks/off/_common.py` | `test_scr_analyst_review.py`, integration |
| ANL-21 | The optional `CheckSpec/CheckMeta.severity_rationale` and `fp_note` fields are filled at registration from the Why/Severity/FP parts of the module docstring (present on all 194+1 checks). Carried into `Finding` and the JSON. The MD/HTML finding block shows "Base severity rationale", "FP note" and "Score contribution". Also in `malscope checks show ID` | `core/check.py`, `core/models.py`, `reporting/{view,markdown,html}.py`, `cli/commands/checks.py` | `tests/unit/core/test_check_notes.py`, integration |
| S5 / ANL-17 | On a dedup tie: severity first, then the lower ID | `deterministic.py` | `test_det_v110.py`, `test_deterministic.py` (9.4 example updated) |
| S7 / ANL-25 | OFF-008: critical when Auto_Open + a `veryHidden` macro sheet + EXEC/CALL/REGISTER occur together (v1.1.0). Catalog updated | `off_008` | `test_off_analyst_review.py` |
| S8 / ANL-27 | ELF-004 `score_points = 20`. **Additional finding:** `CheckSpec.score_points` (ADR-18 source 2) was never passed from the orchestrator to the scorer. A `set_check_metadata` call was added | `elf_004`, `pipeline/orchestrator.py` | `test_off_analyst_review.py`, fixture scan (`rwx_preload.so` 35) |
| ANL-16 | `CheckSpec.requires_settings`. GEN-020 returns `not_applicable` when there is no rule directory. The coverage table in MD/HTML is grouped by `(check, status, reason, detail)` | `core/check.py`, `pipeline/engine.py`, `gen_020`, `reporting/view.py` | integration (`skipped_total == 0`) |
| ANL-18 | Containment matching for STR-family targets (normalised, ≥ 6 characters, trailing noise trimmed) | `pipeline/aggregate.py` (`_contained`) | `test_aggregate_analyst_review.py`, `test_review_regressions.py::test_iso_member_pe_is_not_embedded` (updated) |
| ANL-19 | STR-001: in code types a bare domain is accepted only inside a quoted literal | `str_001` | `test_scr_analyst_review.py` |
| ANL-22 | A "Score contribution" line per finding (`20 = 20 (rule_ref) x 0.7 (static-string) x 0.85 (confidence medium)`). `Module:Lline @0x…` in the evidence. A summary of the cited finding in CMB evidence. Check ID and points in the fallback rationale. GEN-017 medium title. PDF-010's title becomes "Attachment auto-launch …" only when it sees `exportDataObject nLaunch` | `reporting/*`, `scoring/providers/fallback.py`, `pdf_010`, `gen_017` | `test_off_analyst_review.py`, integration |
| ANL-23 | (1) The UNC regex no longer takes the backtick (UTF-16 block size). (2) HTM-006's `location=` value ends at the closing quote. (3) LNK appended data `<lnk_appended@off>`. (4) The OFF-020 lure evidence carries a `location` (origin/text view) | `str/_patterns.py`, `htm/_patterns.py`, `extractors/textual.py`, `off_020` | `test_scr_analyst_review.py` |
| ANL-24 | A `System.Net.Mail.SmtpClient::.ctor` MemberRef and a password literal were added to the `reflective_loader.exe` fixture; NET-006 fires | `tests/fixtures/build_fixtures.py` | fixture scan |
| ANL-28 | Catalog §9.1/§9.2 aligned with `det-v1.1.0`: factors 1.0/0.7/0.5, explicit-confidence rule, severity cap, high floor, dedup tie. §6.2 (extension +2), GEN-017, HTM-009 and SCR-011 logic updated | `docs/design/02_CHECK_CATALOG.md` | `catalog_sync` |
| ANL-30 | OFF-001 `T1059.005`. OFF-002 `T1204.002, T1059.005`. ARC-003 `T1553.005` only on disk images and 7z/RAR (`extra_attack`). ARC-005 `T1027`. Catalog updated too | the related checks + catalog | `test_off_analyst_review.py` |

Contract additions were written to `docs/adr/RFC-LOG.md` (4 lines). The JSON schema snapshot (`docs/schema/report.schema.json`) was regenerated.

## 4. Deferred / partial

* **ANL-12 (extracting an embedded PE as a child):** Deferred. The GEN-009 finding already exists and is now a single finding (on the child). If an `embedded_pe` extractor is written, GEN-009's child-range exclusion rule (`_child_owned`) must not exclude that PE child. The rule already does not exclude the first byte where the PE starts.
* **S7, `xlm_autoopen.xls`:** Code and catalog applied. But the BIFF8 analyzer does not decompile XLM formulas (`OleModel.macro_formulas` is filled only from OOXML). That is why the `.xls` in the calibration stays at 28. Work needed: extract formula text from BIFF `FORMULA`/`NAME` records (analyzer WP).
* **ANL-22 item 5 (check titles in the console rationale):** Check ID and points were added to the fallback rationale. The check *title* was not added, because `Contribution` does not carry a title.
* **ANL-25 note (new check for OOXML DOCTYPE):** Left out of scope as a NEXT proposal.
* **Direction choice in OFF-014:** an OLE object extracted from an RTF whose root CLSID is Equation is reported by the **RTF**; the child returns `passed`. Rationale: the RTF object record carries objclass, CLSID and the full `\objdata` size. The child's stream-size rule (< 32 B → high) cannot see padding outside the stream and would wrongly lower critical to high. Only objects recognisable from inside the OLE (an `Equation Native` stream alone, ProgID) stay on the child.

## 5. Quality gate

* `python -m pytest -q` (last run): **1222 passed, 24 xfailed, 2 failed**. This work added more than 70 new regression tests. None of the red tests are in this work's files:
  * `tests/unit/pipeline/test_misc.py::test_collect_targets_sorted_skips_symlink_and_fifo`: `pipeline/intake.py` is being edited by another agent.
  * `tests/qa/test_qa_review.py::test_letter_padding_does_not_time_out_str_checks`: the `xfail(strict, BUG-06)` test became XPASS. It is a timing test and in the scope of the agent doing the QA fixes; the mark was deliberately left in place.
  * In intermediate runs `tests/checks/gen/test_wp3_redos.py[IOC_LEGIT_ABUSE_01]` may exceed the 1 s threshold under load. It is a flaky timing test and passes when run alone.
  * The `xfail` mark of BUG-18 (`test_smuggling_reported_once_parent_or_script_child`) was removed. The ANL-11 fix closed this bug.
* `ruff check`: this work's files are clean. The remaining warnings are in `cli/commands/config.py`, `pipeline/intake.py` (concurrent agent) and the embedded HTML/JS/VBA content lines in `tests/fixtures/build_calibration.py`. Those lines were not split because the scenario bytes would change.
* `black --check`: clean. `mypy --strict src`: 0 errors in this work's files. The remaining 3 errors are in `pipeline/intake.py` (concurrent agent).
* `python tools/seclint.py src`: 0 errors. `python tools/catalog_sync.py`: in sync (MVP 195 = registered 195).

## 6. Reproduction

```bash
cd malscope
python tests/fixtures/build_calibration.py --out /tmp/cal
PYTHONPATH=src python -m malscope scan /tmp/cal --no-ai -q --json /tmp/cal_json
python -m pytest -q tests/integration/test_review_regressions.py   # includes the calibration gate
```

`test_calibration_gate_benign` and `test_calibration_gate_chains` apply the recommendation in review §8 as a CI gate. Every `benign/*` file must score < 20 (auto-exec macro < 45). Every `chains/*` file must score ≥ 70 (BIFF XLM ≥ 20).
