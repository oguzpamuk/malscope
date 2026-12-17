# malscope — Detection Quality Review from an Analyst's Perspective

> **Author:** Senior Malware Analyst (owner of 02_CHECK_CATALOG) · **Date:** 2026-11-02
> **Scope:** The whole harmless fixture set (52 files), 23 new calibration scenarios, a code ↔ catalog comparison of ≥ 3 checks from each of the 14 families, the score model (`det-v1.0.0`) and report explainability.
> **Method:** `PYTHONPATH=src python -m malscope scan <dir> --no-ai -q --json <out>`; the `findings`, `scoring.deterministic.contributions` and `check_results` fields of the JSON reports were reviewed line by line. No code was changed. The only file added: `tests/fixtures/build_calibration.py` (calibration scenarios).
> **Important note (moving target):** During the review another developer was making fixes in the same tree (between 22:00 and 22:03, `checks/off/_common.py`, `off_001_vba_project.py`, `correlation/cmb_001_*.py`, `correlation/_common.py`, `gen_007_polyglot.py`, `gen_009_embedded_pe.py` changed). That is why the same file (`autoopen.docm`) first gave 4 findings and then 2. This is **not** a determinism bug; the code changed. The tables below belong to the **last scan at 22:03**. Problems fixed during the review are marked "✅ fixed during the review"; the regression-test recommendation is kept.

---

## 1. Summary (BLUF)

* **Critical chains are generally caught correctly.** LNK + LOLBin + padding, ISO + hidden DLL + LNK, HTML smuggling, Follina, OLE2Link, Equation Editor, macro + Shell + URLDownloadToFile (CMB-001), double-extension ZIP and GrimResource get ≥ 70 (Malicious). Most of these scores come from the **critical floor (70)**, not from summed points.
* **The score model systematically under-weights (ANL-01, ANL-15).** The evidence-kind factor and the finding-confidence factor are applied together. Because confidence is already derived from the evidence kind, a `static-string` finding gets a factor of 0.595 and an `inferred` finding 0.30. Catalog §9.2 foresees only the evidence-kind factor. In addition, matches in VBA and script code are labelled `static-string`. That is why `AutoOpen` gets 11.9 instead of 20, and the injection API triple 6 instead of 20 points.
* **`rule_ref` points ignore severity (ANL-04).** Low and medium findings get high points: SCR-011 (low) 15, GEN-001 (medium) 15, PE-019 (medium) 20. This inflates the score effect of benign false positives.
* **A single high finding can stay in the "likely_benign" band (ANL-05).** Examples: a ZIP with path traversal 15, a PE with injection imports 11, a PE appended to a PNG 18.
* **Benign FP rate:** 3 of 13 benign scenarios scored ≥ 20 (23%). Of these, `team_macro.xlsm` is debatable. The definite FPs are `index.html` (23) and `maintenance.ps1` (27); these two make 15%. FP finding rate: 5 of the 12 risk findings in 13 files are meaningless (42%).
* **Malicious-chain FNs:** 7 of 10 chains scored ≥ 70. `stager.ps1` (a one-line `IEX DownloadString` + AMSI keywords) got **0 points / no_static_evidence** (ANL-03). `xlm_autoopen.xls` stayed at 28. `invoice_openaction.pdf` reached 70 only thanks to an FP (GEN-001); with the FP fixed it drops to 55 (ANL-13).
* **Known suspicions:** (a) the parent/child duplicate finding ✅ was fixed during the review for OFF, but the same class continues in HTML/RTF/PNG (ANL-11). (b) The GEN-009 ISO exclusion ✅ is fixed. But the embedded PE is not extracted as a child (ANL-12). (c) AutoOpen at 20/100 is **reasonable**, because the macro contains only `MsgBox`; the real chain gets 70. Still, 11.9 points is low because of ANL-01/15. (d) GEN-020 is counted as `skipped` on every artifact. It does not affect the score but pollutes every report and the AI summary (ANL-16).

The 6 priority fixes: **ANL-01, ANL-02, ANL-03, ANL-04, ANL-05, ANL-15**. By simulation, if these six are applied together with the ANL-06..09 FP fixes, benign FPs drop from 3/13 to 1/13. The scores of malicious chains are preserved (§5.4).

---

## 2. Fixture set: finding-level review (52 files, final state)

Columns: deterministic score · verdict · number of risk findings (excluding info and suppressed) · top contributors · analyst assessment. Points are `base × factor`.

| Fixture | Score | Verdict | # | Top contributors | Analyst assessment |
|---|---|---|---|---|---|
| `appended.lnk` | 54 | suspicious | 5 | LNK-001 20, LNK-005 15, GEN-008 8, GEN-014 8 | Correct. The appended ZIP child is named `<lnk_cmdline@288>` (wrong label, ANL-23) |
| `autoopen.doc` | 20 | suspicious | 2 | OFF-002 11.9, OFF-001 8 | Reasonable (see §3c). OFF-002 points low because of ANL-01/15 |
| `autoopen.docm` | 20 | suspicious | 2 | OFF-002 11.9, OFF-001 8 | ✅ Duplicate finding fixed (the first scan had 4 findings) |
| `bomb_20mb.zip` | 30 | suspicious | 2 | ARC-005 15, GEN-017 15 | **FP:** GEN-017 reports deflate noise as "base64 blob → data", with the title "executable content" (ANL-06) |
| `clickfix.html` | 70 | malicious | 4 | GEN-001 15, HTM-003 11.9, STR-012 8.9 | Verdict correct. **FP:** GEN-001 `script0.js` (ANL-02). HTM-003 exists in both the HTML and the child; `floor_reason` contains HTM-003 twice (ANL-11) |
| `dde.docx` | 20 | suspicious | 1 | OFF-012 20 | Correct (high in the catalog; not Malicious on its own) |
| `double_ext.zip` | 70 | malicious | 3 | ARC-002 25, ARC-003 15, GEN-002 15 | Correct |
| `embedded.pdf` | 53 | suspicious | 4 | GEN-017 15, PDF-004 15, GEN-001 15, GEN-014 8 | PDF-004 correct. GEN-001 `test.exe` with real type `text` (EICAR) is debatable; the deception goes the other way (too many points per ANL-04) |
| `encrypted.doc` | 15 | likely_benign | 1 | OFF-016 15 | **Wrong verdict:** there is no visibility and `skipped:encrypted` is never produced. It should be `inconclusive` (ANL-10) |
| `encrypted_flag.zip` | 30 | suspicious | 2 | ARC-003 15, ARC-004 15 | Correct |
| `equation.rtf` | 70 | malicious | 4 | OFF-014 20, GEN-017 15, RTF-001 8 | Verdict correct. **FP:** GEN-017 counts the RTF's own `\objdata` hex as an "encoded blob" (ANL-06). OFF-014 exists in both the RTF and the `Equation.3` child (ANL-11) |
| `follina.docx` | 70 | malicious | 2 | OFF-010 20, STR-009 11.9 | Correct. STR-009 should have been suppressed by OFF-010 (catalog 5.3; ANL-18) |
| `grimresource.msc` | 70 | malicious | 2 | WIN-004 11.9, GEN-006 3 | Correct (floor). WIN-004 points 11.9 because of ANL-01 |
| `hidden_loader.iso` | 76 | malicious | 11 | LNK-001 20, ARC-003 15, LNK-002 15, LNK-004 15 | ✅ GEN-009 ISO FP fixed (previously +15). The STR copies at ISO level are now "suppressed_by: STR-010" (self-reference; ANL-11) |
| `injection_imports.exe` | 11 | likely_benign | 2 | PE-010 6, PE-028 5 | **Score low:** the classic `OpenProcess+VirtualAllocEx+WriteProcessMemory+CreateRemoteThread` is 20×0.30 = 6 (ANL-01, ANL-05) |
| `launch.pdf` | 40 | suspicious | 2 | PDF-002 20, PDF-003 20 | Correct |
| `lolbin_padding.lnk` | 71 | malicious | 7 | LNK-001 20, LNK-002 15, LNK-004 15, LNK-003 8 | Correct (LNK-002 → critical, the catalog §2 example). STR-010 and LNK-004 count the same UNC twice (ANL-18) |
| `min_x64.dll` | 25 | suspicious | 2 | PE-019 20, PE-028 5 | Correct (ReflectiveLoader → high) |
| `min_x86.exe` | 5 | likely_benign | 1 | PE-028 5 | Correct |
| `no_sections` | 8 | likely_benign | 1 | ELF-002 8 | Correct |
| `obfuscated_names.pdf` | 45 | suspicious | 5 | PDF-007 15, GEN-001 15, PDF-010 11.9, PDF-008 3 | **FP:** GEN-001 `obj6.js` (ANL-02) |
| `ole10native.doc` | 38 | suspicious | 3 | OFF-013 15, GEN-001 15, GEN-014 8 | OFF-013 correct. GEN-014 on both the root and the child (ANL-11) |
| `ole2link.rtf` | 70 | malicious | 3 | RTF-003 20, GEN-017 15, RTF-001 8 | Verdict correct. GEN-017 FP (ANL-06) |
| `onload.svg` | 26 | suspicious | 3 | GEN-001 15, HTM-008 8.9, HTM-006 1.8 | **The score comes from an FP:** 11 without GEN-001. HTM-006's evidence runs past the attribute boundary into the next tag (ANL-23) |
| `openaction_js.pdf` | 35 | suspicious | 3 | PDF-002 20, GEN-001 15 | GEN-001 FP (ANL-02). The real value is 20 |
| `phish.html` | 30 | suspicious | 3 | HTM-004 20, HTM-009 8, HTM-006 1.8 | Correct. HTM-004 gets 20 points while medium (ANL-04) |
| `png_pe_polyglot.png` | 18 | likely_benign | 3 | GEN-009 15, GEN-008 3 | **Verdict low:** a full PE appended to an image should not be likely_benign (ANL-05). The PE is not extracted as a child and the PE checks do not run (ANL-12) |
| `reflective_loader.exe` | 11 | likely_benign | 3 | NET-002 6, PE-028 5 | Low (ANL-01). NET-006 does not fire; the catalog requires a `SmtpClient/NetworkCredential` MemberRef, which the fixture lacks (ANL-24) |
| `remote_template.docx` | 20 | suspicious | 1 | OFF-009 20 | Correct. OFF-011 correctly suppressed |
| `rwx_preload.so` | 25 | suspicious | 3 | ELF-001 10, ELF-007 8.9, ELF-004 6 | **Low:** an LD_PRELOAD rootkit + `/dev/tcp` reverse shell + RWX gets 25 (ANL-01, ANL-27) |
| `sample.bat/php/py/sh/wsf.fixture` | 0 | no_static_evidence | 0 | — | Correct (harmless samples; TN) |
| `sample.hta.fixture` | 35 | suspicious | 3 | GEN-007 15, GEN-001 15, SCR-019 4.8 | **Two FPs:** GEN-007 counts the HTA's own `<hta:application>` tag as a "polyglot" (ANL-09). GEN-001 `script0.js` (ANL-02). The real value is ~8 |
| `sample.js.fixture` | 12 | likely_benign | 1 | SCR-004 11.9 | Reasonable |
| `sample.ps1.fixture` | 70 | malicious | 3 | SCR-004 11.9, SCR-003 8.9 (floor SCR-005) | Correct. SCR-005 is critical; the contribution table shows "0, counted under SCR-004" (ANL-17) |
| `sample.ps1_encoded.fixture` | 24 | suspicious | 2 | GEN-017 15, STR-012 8.9 | **FN:** SCR-002 does not run. The root artifact has type `text` (ANL-03) |
| `sample.sct.fixture` | 12 | likely_benign | 1 | SCR-020 11.9 | Reasonable |
| `sample.vbs.fixture` | 2 | likely_benign | 1 | SCR-018 1.8 | **IOC FP:** STR-001 extracts `sh.run` as a domain (ANL-19) |
| `signed_after_cert.exe` | 8 | likely_benign | 1 | PE-027 8 | Correct |
| `smuggling.html` | 86 | malicious | 8 | HTM-001 15, GEN-001 15, GEN-017 15, HTM-002 15 | Verdict correct. HTM-001/002 and GEN-017 duplicated in the HTML + `script0.js` (ANL-11). GEN-001 FP |
| `strings_fixture.bin` | 55 | suspicious | 11 | STR-013 14.9, STR-009 11.9, STR-019 11.9, STR-006 8.9 | Correct. Each STR finds its own evidence |
| `tls_overlay_resource.exe` | 35 | suspicious | 6 | PE-024 15, PE-023 10, PE-028 5, PE-021 3 | Correct. For the overlay child (a corrupt ZIP) there is a GEN-012 low and 10 `parse_failed` skips; reasonable |
| `traversal.zip` | 15 | likely_benign | 1 | ARC-001 15 | **Verdict low:** the only purpose of a `../../Startup/` traversal is to write outside the target (ANL-05) |
| `unc.scf` | 23 | suspicious | 3 | WIN-002 15, STR-010 4.8, GEN-006 3 | Correct. STR-010 should be suppressed by WIN-002 (ANL-18) |
| `upx_rwx.exe` | 25 | suspicious | 4 | PE-001 10, PE-004 10, PE-028 5 | Correct |
| `webdav.library-ms` | 27 | suspicious | 3 | WIN-003 15, STR-010 8.9, GEN-006 3 | Correct (the same UNC counted twice, ANL-18) |
| `webdav.url` | 42 | suspicious | 4 | WIN-001 15, WIN-002 15, STR-010 8.9 | Correct. Catalog: WIN-001 **suppresses STR-010**. Suppression not applied (ANL-18) |
| `xlm_hidden.xls` | 28 | suspicious | 2 | OFF-008 20, OFF-017 8 | Low (ANL-25) |
| `xxe.docx` | 0 | no_static_evidence | 0 | — | ST-18 is a safe-parsing test, not a check. A DOCTYPE in OOXML is abnormal but has no catalog counterpart (NEXT proposal, ANL-25 note) |

**Evidence accuracy sample:**
* ISO entry offset `0xa800 = 43008 = LBA×2048` ✓.
* LNK `structure_size=288` = start of the appended data ✓.
* `clickfix.html` @142 `navigator.clipboard.writeText(` ✓.
* LNK UTF-16 UNC @870 ✓. But the value ends with `` ` ``: the size field of the next ExtraData block (`0x60 0x00`) was taken for a character (ANL-23).
* Offsets in VBA evidence are relative to the module source (`@0xdf`). The report does not say so and does not show a line number (ANL-22).

**ATT&CK mapping:** Mostly correct (HTM-001 T1027.006, LNK-004 T1027.012/T1187, PE-023 T1036.005, OFF-010 T1203/T1218, ARC-002 T1203). The ones to fix are in ANL-30: OFF-001 T1137, OFF-002 T1137.001, ARC-003 T1553.005 for ZIP, ARC-005 T1499.004.

---

## 3. Known suspicions

### (a) The same finding counted twice on parent and child

**Correct behaviour per catalog §5.1/§8.7:** an observation produces **one finding**. The finding lives on the **most specific artifact** that carries the observation's location most precisely. VBA findings are produced on the `vba_source` child; the document level returns `passed`. In OOXML the modules are two levels down (`ooxml > vbaProject.bin > ModuleN.vba`), so "grandchildren" must be considered too. OFF-001 (project present) must be produced **once**, for the `vbaProject.bin` OLE child **or** the root. The dedup points in the score already count it once. The real harm is: `finding_stats` (high 2 instead of 1), an inflated console and AI summary, and the SOC analyst's question "are there two separate macros?".

**Status:** ✅ fixed during the review for OFF-001/002 and CMB-001 (`checks/off/_common.py: has_vba_project_child`, `off_001_vba_project.py`, `correlation/_common.py`). In the last scan `autoopen.docm` → OFF-001 @ `vbaProject.bin`, OFF-002 @ `Module1.vba`, CMB-001 only at the root. **The same class of problem continues in other families** (ANL-11): HTM-001/002/003 and GEN-017 in the HTML and in `script0.js`, OFF-014 in the RTF and in `Equation.3`, GEN-014 on the root and the child, GEN-009 in the PNG and in `<trailing@67>`. In addition, `clickfix.html` lists the same check twice in its `floor_reason` field.

### (b) GEN-009 firing on a normal DLL inside an ISO

The catalog says for GEN-007 that "signatures that are a normal part of the container are excluded". The purpose of GEN-009 (a PE **inside** a document, image or script) needs the same reading. In the first scan GEN-009 high (+15 structure) was produced for `hidden_loader.iso`. Its location was the extent of PAYLOAD.DLL (0xa800), a file that had already been extracted as a child and reported by ARC-003. ✅ Fixed during the review (`gen_009_embedded_pe.py:37-41`, `excluded_ranges` for archive/diskimage). The score dropped from 91 to 76; the verdict did not change. **Remaining problem:** in a real polyglot (PNG + PE), GEN-009 **does not extract the match as a child** (catalog: "The match is extracted as a child"). No PE check is applied to the embedded PE (ANL-12).

### (c) A document with an AutoOpen macro at 20/100

The fixture macro (`tests/fixtures/build_fixtures.py`, `off/autoopen.doc[m]`) contains only `Sub AutoOpen()` / `MsgBox "malscope-test"`. Catalog §11.3 also describes it as "auto-exec present, no malicious action". **Analyst opinion:** a macro document with only auto-exec should be **Suspicious (20–44)**, not Malicious. 20 is the floor of that band, so **the verdict is reasonable**. But the composition of the points is wrong. OFF-002 (high, `rule_ref autoexec_doc=20`) gets 11.9 instead of 20. There are two reasons: the VBA match is labelled `static-string` (0.7) and is penalised a second time by `medium` confidence (0.85) (ANL-01, ANL-15). With the fix it becomes 28. The real chain (`chains/invoice_macro.docm`: Document_Open + Shell + URLDownloadToFile + "Enable Content" lure) gets 70 and CMB-001 + CMB-002 fire correctly. A benign corporate macro (`benign/team_macro.xlsm`, Workbook_Open + AutoFit) also gets 20. Both getting the same score is acceptable: an auto-exec macro in an e-mail attachment should always be reviewed. But there is no additional signal (other than CMB-001) that separates a harmless macro from a malicious one.

### (d) GEN-020 counted as "skipped" on every artifact when yara-python is absent

Even when no rule directory is configured, GEN-020 gets `skipped:missing_dependency` on every artifact. Reason: `requires=("yara-python",)` (`gen_020_yara.py:111`) is evaluated before the rule check. Effects:
* **No effect on the score.** `_VISIBILITY_SKIPS` contains only `parse_failed/encrypted`.
* **Coverage** drops by ~1–2% per artifact (e.g. 98.4%). The threshold is 90%, so it does not lower confidence.
* **The report gets polluted:** every report has a `Limitations: N checks skipped (missing_dependency N)` line, and the MD "Coverage" table has **one row per artifact**. An archive with 1000 entries gives 1000 rows. The same limitation goes into the AI summary.

If there are no rules at all, the absence of yara-python is **not a loss of coverage**. The correct status is `not_applicable` or `passed (yara_rules_evaluated=0)` (ANL-16).

---

## 4. Catalog ↔ code comparison (≥ 3 checks per family)

| Family | Check | Catalog | Code / observation | Result |
|---|---|---|---|---|
| GEN | GEN-001 | Extension → allowed-type table | `.js → {JS, TEXT}` (`gen_001_extension_mismatch.py:95`). The names invented by extractors, `script{i}.js` (`extractors/textual.py:93`) and `obj{id}.js` (`extractors/binary.py:182`), clash with `html_script`/`pdf_js` | ❌ ANL-02 |
| GEN | GEN-007 | Primary type at offset 0 and normal parts excluded | The HTA file's own `<hta:application>` tag (offset 12) counts as a high polyglot (`_embedded.py:63-64`, `_HIGH_KINDS` "hta") | ❌ ANL-09 |
| GEN | GEN-009 | Embedded PE + child extraction; normal parts of archives/ISOs excluded | Exclusion ✅ fixed; no child extraction | ⚠ ANL-12 |
| GEN | GEN-017 | Decode → high if EXEC/archive; image/text medium; `data:image` excluded | RTF `\objdata`/`\pict` hex and binary noise counted; hit also "to data"; a medium finding gets 15 points | ❌ ANL-06, ANL-04 |
| GEN | GEN-020 | One check per configured rule directory | Dependency skip even with no rules | ⚠ ANL-16 |
| STR | STR-001 | Bare domain, TLD-validated | `sh.run` (VBS member access) counted as a domain; `.run` is a valid gTLD | ⚠ ANL-19 |
| STR | STR-010 | UNC/WebDAV; suppressed by LNK-004/WIN-001/WIN-002/OFF-009 | Regex ✓. Suppression depends on an exact value match; `LNK.ICON_LOCATION=\\…` ≠ `\\…`` ` `` | ❌ ANL-18 |
| STR | STR-012 | Hidden/encoded PowerShell flags | ✓ (`powershell.exe\n-w hidden` in the LNK, `-enc` in text) | ✓ |
| PE | PE-010 | Classic/APC/hollowing/section patterns | ✓ pattern. Evidence `inferred` → confidence low → ×0.30 | ✓ logic / ❌ score ANL-01 |
| PE | PE-019 | ReflectiveLoader → high; `DllRegisterServer` + ≤ 3 exports + unsigned → medium | ✓ logic. A medium finding gets `injection_shellcode=20` points; small unsigned COM DLLs +20 | ⚠ ANL-04 |
| PE | PE-028 | Security dir 0 → low, +5 | ✓ | ✓ |
| NET | NET-002 | `Assembly::Load` MemberRef | ✓ (the ×0.30 problem) | ✓ / ANL-01 |
| NET | NET-004 | P/Invoke of dangerous APIs | ✓, dedup in the `injection` group | ✓ |
| NET | NET-006 | SMTP host + port + e-mail **and** `SmtpClient`/`NetworkCredential` | No MemberRef in the fixture → passed. The code matches the catalog; the fixture expectation is wrong | ⚠ ANL-24 |
| ELF | ELF-001 | RWX PT_LOAD | ✓ | ✓ |
| ELF | ELF-004 | ≥ 3 libc exports + dlsym **or** `/etc/ld.so.preload` | ✓. Points `persistence=10` × 0.595 = 6 | ✓ / ANL-27 |
| ELF | ELF-007 | `/dev/tcp/…` etc. | ✓ | ✓ |
| OFF | OFF-001/002 | VBA findings only on `vba_source` | ✅ fixed during the review | ✓ |
| OFF | OFF-008 | Auto_Open defined name → high | ✓ | ✓ / ANL-25 |
| OFF | OFF-016 | If encrypted, dependent checks `skipped:encrypted` | `EncryptedContent` (`core/errors.py:106`) is never raised anywhere | ❌ ANL-10 |
| RTF | RTF-001 | `\object` + `\objdata`, child | ✓ | ✓ |
| RTF | RTF-003 | URL moniker → critical | ✓ | ✓ |
| RTF | RTF-004 | ≥ 2 indicators | `ole2link.rtf` has only hex noise (1 indicator) → passed | ✓ |
| PDF | PDF-005 | Full-page link → medium | ✓ (the `q3_report.pdf` builder produces a full-page link) | ✓ |
| PDF | PDF-008 | ≥ 4 `%%EOF` → low | ✓ | ✓ |
| PDF | PDF-010 | Heap spray **and** `exportDataObject nLaunch` | ✓ logic. The title ("Exploit/heap-spray") does not describe the nLaunch case | ⚠ ANL-22 |
| LNK | LNK-002 | Padding + LOLBin → critical | ✓ | ✓ |
| LNK | LNK-004 | UNC → high; LOLBin + document icon → medium | ✓ (msedge.exe,11 and imageres.dll → medium). A medium finding gets 15 points | ✓ / ANL-04 |
| LNK | LNK-007 | `Invoice.pdf.lnk` → LOLBin | ✓ | ✓ |
| SCR | SCR-002 | script_group + cmdline | ✓ (`lnk.cmdline`). One-line `.ps1` files stay of type `text` | ⚠ ANL-03 |
| SCR | SCR-011 | (e) mixed case: ≥ 4 case changes | Canonical PascalCase is counted: `Invoke-WebRequest` = 5 changes (`scr_011_string_obfuscation.py:34-36,57-59`) | ❌ ANL-07 |
| SCR | SCR-018 | WSH ProgID → low | ✓ | ✓ |
| ARC | ARC-001 | Traversal → high; full Startup path → critical | ✓ (`../../Startup/` is not a full Startup path → high) | ✓ / ANL-05 |
| ARC | ARC-003 | Executable inside a container | ✓ | ✓ |
| ARC | ARC-005 | Ratio ≥ 100 and > 10 MB, without unpacking | ✓ (1029:1) | ✓ |
| HTM | HTM-004 | Brand + external logo → high | ✓ (no logo in the fixture → medium). The catalog's "Sev." line says "logo/title", the Logic line requires both: ambiguous | ⚠ catalog |
| HTM | HTM-006 | Meta refresh / location / hidden iframe | ✓. The evidence window overruns | ⚠ ANL-23 |
| HTM | HTM-009 | `href/src/action` + exec/script extension | The code matches the catalog; **the catalog is wrong**: `<script src=…jquery.min.js>` counts as a "download link" | ❌ ANL-08 |
| WIN | WIN-001 | file:// + WebDAV → high; suppresses STR-010/009 | ✓ logic, ❌ suppression | ANL-18 |
| WIN | WIN-002 | IconFile UNC | ✓ | ✓ |
| WIN | WIN-004 | GrimResource → critical | ✓ | ✓ |
| CMB | CMB-001 | auto-exec + command + download | ✓ (`.doc` and `.docm`) | ✓ |
| CMB | CMB-005 | decode → EXEC + high on the child | ✓ (LNK `-enc` → IEX DownloadString; smuggling → ZIP → exe) | ✓ |
| CMB | CMB-010 | Low visibility → info, `inconclusive` verdict suggestion | The finding is produced but has no effect on the verdict | ❌ ANL-10 |

**Inconsistency inside the catalog:** §9.2 gives the evidence factors as `decoded-string 0.8 / static-string 0.6 / inferred 0.4`. `weights.toml` and 03 §7.2 use `1.0 / 0.7 / 0.5`. §9 says "03 is the single source of the algorithm"; the §9.2 text should be updated (ANL-28).

---

## 5. Score calibration

### 5.1 Scenarios

`tests/fixtures/build_calibration.py --out DIR` produces two deterministic groups. All follow catalog §11.1: EICAR, a `C3` PE, `.invalid` hosts, a `NeverCalled` subroutine that is never called.

* **benign/** (13): a plain-text release note, a normal PDF (link), a macro-free docx (hyperlink + core props), an xlsx with a hidden sheet, a small unsigned PE (normal imports, VersionInfo, `asInvoker` manifest), a normal ZIP (txt + pdf + png), a normal HTML page (CDN jQuery, an analytics snippet, an on-site search form, PDF/MSI links), a PowerShell administration script (Get-Service, Get-WinEvent, downloading an MSI with Invoke-WebRequest, msiexec), an installation `.bat`, a minified JS library, an RTF with a picture (`\pict` hex), a Word shortcut (LNK), a corporate macro xlsm (Workbook_Open + AutoFit).
* **chains/** (10): macro docm/doc (Document_Open + Shell + URLDownloadToFile + Declare + "Enable Content" lure), `Invoice.pdf.lnk` (powershell `-w hidden -nop -enc` → IEX DownloadString, Edge PDF icon), ISO (hidden DLL + rundll32 LNK), HTML smuggling (ZIP → exe), PDF /OpenAction `exportDataObject nLaunch:2` + embedded exe, RTF Equation.3 (0x41 padded), a ZIP containing `Invoice.pdf.exe`, XLM Auto_Open + veryHidden macro sheet, a PowerShell stager (`IEX DownloadString` + AMSI keywords).

### 5.2 Results (det-v1.0.0, final state)

**Benign files** (expected: < 20, 0–1 findings)

| Scenario | Score | Verdict | # | Top contributors | Assessment |
|---|---|---|---|---|---|
| `release_notes.txt` | 0 | no_static_evidence | 0 | (STR-001 info) | ✓ |
| `q3_report.pdf` | 8 | likely_benign | 1 | PDF-005 8 | ✓ (the builder produces a full-page link) |
| `letter.docx` | 3 | likely_benign | 1 | OFF-011 3 | ✓ |
| `budget.xlsx` | 8 | likely_benign | 1 | OFF-017 8 | ✓ |
| `atlashelper.exe` | 5 | likely_benign | 1 | PE-028 5 | ✓ |
| `report_bundle.zip` | 0 | no_static_evidence | 0 | — | ✓ |
| `index.html` | **23** | **suspicious** | 2 | GEN-001 15, HTM-009 8 | ❌ FP: ANL-02, ANL-08 |
| `maintenance.ps1` | **27** | **suspicious** | 2 | SCR-011 15, SCR-004 11.9 | ❌ FP: ANL-07 (+ ANL-04) |
| `install.bat` | 0 | no_static_evidence | 0 | — | ✓ |
| `tiny-utils.min.js` | 0 | no_static_evidence | 0 | — | ✓ |
| `summary_with_picture.rtf` | 15 | likely_benign | 1 | GEN-017 15 | ⚠ FP finding (ANL-06); stayed below the band |
| `word_shortcut.lnk` | 3 | likely_benign | 1 | GEN-006 3 | ✓ |
| `team_macro.xlsm` | 20 | suspicious | 2 | OFF-002 11.9, OFF-001 8 | ~ acceptable (auto-exec macro) |

FP rate (≥ 20): **3/13 = 23%**. Definite FPs: 2/13 = 15%. 5 of 12 risk findings are meaningless (GEN-001, HTM-009, SCR-011, GEN-017; one of HTM-009's two evidence items is a legitimate MSI link). Average score 8.6.

**Malicious chains** (expected: ≥ 70 or at least ≥ 45)

| Scenario | Score | Verdict | # | Top contributors | Assessment |
|---|---|---|---|---|---|
| `invoice_macro.docm` | 70 | malicious | 7 | CMB-001 20, CMB-002 15, OFF-003 11.9, OFF-004 11.9 (floor CMB-001) | ✓ |
| `invoice_macro.doc` | 70 | malicious | 5 | CMB-001 20, OFF-003 11.9, OFF-004 11.9, OFF-001 8 | ✓ |
| `Invoice.pdf.lnk` | 80 | malicious | 14 | LNK-001 20, SCR-004 20, CMB-005 15, GEN-002 15 (floor CMB-005, SCR-005) | ✓ |
| `invoice_iso_loader.iso` | 83 | malicious | 10 | PE-019 20, LNK-001 20, ARC-003 15, LNK-004 15 (floor CMB-003) | ✓ |
| `invoice_smuggling.html` | 83 | malicious | 10 | CMB-005 15, HTM-001 15, ARC-003 15, GEN-001 15 | ✓ (including the GEN-001 FP) |
| `invoice_openaction.pdf` | 70 | malicious | 7 | PDF-002 20, GEN-017 15, PDF-004 15, **GEN-001 15** | ⚠ No critical. Reaches 70 via an FP; 55 once the FP is fixed (ANL-13) |
| `invoice_equation.rtf` | 70 | malicious | 4 | OFF-014 20, GEN-017 15, RTF-001 8 | ✓ |
| `invoice_double_ext.zip` | 70 | malicious | 4 | ARC-003 15, CMB-004 15, GEN-002 15 | ✓ |
| `xlm_autoopen.xls` | **28** | suspicious | 2 | OFF-008 20, OFF-017 8 | ⚠ low (ANL-25) |
| `stager.ps1` | **0** | **no_static_evidence** | 0 | — | ❌ FN (ANL-03) |

### 5.3 Concrete recommendations for the score model (`det-v1.1.0`)

| # | Change | File | Concrete value |
|---|---|---|---|
| S1 (ANL-01) | The confidence factor should apply only when the check gives confidence **explicitly**. If confidence was derived from the evidence kind, `factor = evidence_factor[kind]` | `scoring/deterministic.py:191-196` (`_row`); `pipeline/aggregate.py:180` should mark that the confidence was derived (`confidence_source`) | `static-string` 0.595 → **0.70**, `inferred` 0.30 → **0.50** |
| S2 (ANL-15) | Pattern evidence in parsed code artifacts (vba_source, script_group, html_script, pdf_js, cmdline) should be `static-code` | `checks/off/_common.py:100`, `checks/scr/_common.py:327`, the shared HTM helpers | **1.0** for these findings (OFF-002 → 20, OFF-003/004 → 20, HTM-003 → 20) |
| S3 (ANL-04) | `rule_ref` points should be capped by the finding's severity (unescalated medium/low findings should not get high points) | `deterministic.py:_base` | `severity_cap = {medium: 10, low: 5}`; critical/high uncapped. Effect: GEN-001(m) 15→10, GEN-017(m) 15→10, SCR-011(l) 15→5, PE-019(m) 20→10, LNK-004(m) 15→10, HTM-004(m) 20→10, OFF-016(m) 15→10 |
| S4 (ANL-05) | "High floor": if there is at least one counted high finding, score ≥ 20 (the floor of the band). Same mechanism as the critical floor (70), written to `floor_reason` | `deterministic.py:score()` | `high_floor = 20` |
| S5 (ANL-17) | On a dedup tie, higher severity should win first, then the lower ID | `deterministic.py:210` | `key=(points, severity.rank, _neg_id(id))` |
| S6 (ANL-13) | PDF: `/OpenAction` or `/AA` + `exportDataObject(nLaunch≥1)` + an EXEC-type EmbeddedFile → critical (a new CMB-011 or the same-artifact condition in PDF-010) | catalog §8.9 + `checks/pdf` | critical, `rule_ref autoexec_doc` 20 |
| S7 (ANL-25) | OFF-008: Auto_Open defined name **and** veryHidden macro sheet **and** an `EXEC/CALL/REGISTER` formula → critical. Stays high if only the first two are present | `off_008_xlm_macro_sheet.py` + catalog | Fixture 28 → 70 (variant with formulas) |
| S8 (ANL-27) | `score_points = 20` for ELF-004 (rootkit = persistence + defense evasion) | `elf_004_ld_preload_rootkit.py` | `rwx_preload.so` 25 → ~40 |
| S9 (ANL-05) | `rule_ref` for ARC-001 (`11.3/delivery/archive_exploit = 20`) | `weights.toml [rules]` | traversal.zip 15 → 20 |
| — | The other `weights.toml` values (category caps, severity_default) **should not change**. The chains already hit the caps; the problem is the factors and the FPs | — | — |

### 5.4 What-if simulation

The simulation was run on the existing JSON reports. Suppression and dedup were kept as they are. Columns: current score → FP fixes only (ANL-02/06/07/08/09) → FP + S1–S5.

| Scenario | Current | FP fixes | FP + S1–S5 | Verdict (proposed) |
|---|---|---|---|---|
| benign/index.html | 23 | 0 | 0 | likely_benign |
| benign/maintenance.ps1 | 27 | 12 | 10 | likely_benign |
| benign/summary_with_picture.rtf | 15 | 0 | 0 | likely_benign |
| benign/team_macro.xlsm | 20 | 20 | 28 | suspicious (accepted) |
| the other 9 benign | 0–8 | same | same | likely_benign / no evidence |
| chains/invoice_macro.doc[m] | 70 | 70 | 70 | malicious |
| chains/Invoice.pdf.lnk | 80 | 80 | 80 | malicious |
| chains/invoice_iso_loader.iso | 83 | 83 | 71 | malicious |
| chains/invoice_smuggling.html | 83 | 83 | 78 | malicious |
| chains/invoice_openaction.pdf | 70 | **55** | 55 → **≥ 70** with S6 | malicious |
| chains/xlm_autoopen.xls | 28 | 28 | 28 → S7 (with formulas) | suspicious/malicious |
| chains/stager.ps1 | 0 | 0 | 0 → **70** with ANL-03 (SCR-005 critical) | malicious |
| fx/injection_imports.exe | 11 | 11 | 20 | suspicious |
| fx/traversal.zip | 15 | 15 | 20 | suspicious |
| fx/png_pe_polyglot.png | 18 | 18 | 20 | suspicious |
| fx/autoopen.doc[m] | 20 | 20 | 28 | suspicious |
| fx/sample.hta.fixture | 35 | 5 | 8 | likely_benign |
| fx/onload.svg | 26 | 11 | 20 | suspicious |

Result: benign FPs (≥ 20) drop **from 3/13 to 1/13** (only the auto-exec macro remains). All malicious chains stay at ≥ 70; with S6 and ANL-03 the two open FNs close as well. The simulation script was kept outside the review files. Method: S1–S5 are applied to the `scoring.deterministic.contributions` rows and the category caps and floors are recomputed.

> Note: These values were tuned on the **synthetic** set of 23 + 52 files. They do not replace the labelled-corpus calibration in catalog §9.5. `calibrated = false` must stay.

---

## 6. Explainability (console / MD / HTML)

Test: the console, `--md` and `--html` outputs for `chains/invoice_macro.docm` were reviewed. The question was: can a SOC analyst answer "**why** is this finding here, **why** is the score 70?" from the report?

**What is good:**
* MD/HTML have, per finding, a title, a description (CL reference), a recommendation, ATT&CK, the location (artifact path) and the evidence list. If the severity was escalated, a "Severity reason" is shown.
* The "Score explanation" section has the category raw/cap table and a `base / source / evidence / factor / points / note` row **for every finding** (03 §7.3). The floor row (`70 (F-0001)`) is shown too. "Why is the score 70?" can be answered from this table.
* IOCs are defanged and the tree view is clear.

**Gaps** (ANL-21/22/23):
1. **The FP note and the base severity rationale do not reach the report.** Catalog §1 principle 5 makes them mandatory ("severity rationale … and FP note"). The analyst can learn that "Workbook_Open also occurs in corporate macros" only by opening the catalog. `fp_note` and `rationale` should be added to the check metadata and shown in the finding block.
2. **The composition of the factor is not visible.** It says "Factor 0.595" but not that it is `0.7 (static-string) × 0.85 (confidence medium)`. The evidence column shows only the kind. The finding block should have a line "Score contribution: 11.9 = 20 × 0.7 × 0.85 (dedup/cap note)". Right now the analyst has to go back and forth between two sections.
3. **CMB evidence is opaque.** CMB-001's evidence is just `F-0005, F-0006, F-0007`. The evidence should contain a short summary of the cited findings: "OFF-002 `Sub Document_Open` (Module1:L1); OFF-003 `Shell` (Module1:L8); OFF-004 `URLDownloadToFile` (Module1:L1)".
4. **VBA/script evidence has no line or context.** `Shell ` @0x1d9 is shown. The model fills the `line` field, but the MD does not print it and does not say the offset is relative to the module. For the analyst, the real information is the line itself (`Shell "malscope-test.invalid.exe", vbHide`). It should be shown defanged and limited to 160 characters.
5. **The console summary does not answer "why".** The rationale line gives only a list of IDs ("Top contributors: F-0001, F-0002, F-0006"). The check title and points should be added: "CMB-001 Macro auto-exec + download (20, floor)".
6. **The dedup note can be misleading.** In `sample.ps1` the critical SCR-005 shows "0 points, counted under F-0002 (medium SCR-004)" (ANL-17).
7. **The suppression reference points to itself.** `suppressed_by: STR-010` (STR-010 suppressed by STR-010) does not explain the parent/child copy. It should be `suppressed_by: F-0014 (child duplicate)` (ANL-11).
8. **The coverage table is noisy.** GEN-020 skips produce one row per artifact (ANL-16). They should be grouped by `(check, reason)`.
9. **Title and evidence contradict each other.** GEN-017's title says "decodes to executable content", its evidence "decodes … to data". PDF-010's title is "Exploit/heap-spray", its evidence `exportDataObject nLaunch`. In the medium (unescalated) case the title should be "Long encoded blob decoded". In PDF-010 the evidence label should name the technique.

---

## 7. ANL list (by priority)

Severity: **major** = pushes the verdict or score meaningfully in the wrong direction, or misses a class of attack. **minor** = report quality, a one-point deviation, an edge case.

### ANL-01 — Double penalty: evidence kind × confidence
* **Type:** score · **Severity:** major
* **Evidence:** `OFF-002 20 × 0.595 = 11.9`; `PE-010 20 × 0.3 = 6` (`injection_imports.exe` 11 → likely_benign); `NET-002 6`; `HTM-003 11.9`; `ELF-004 5.95`.
* **Root cause:** `scoring/deterministic.py:191-196` `factor = evidence_factor[kind] × confidence_factor[conf]`. Confidence, however, is derived **from the evidence kind** in `pipeline/aggregate.py:180` via `d.confidence or strongest_kind().default_confidence()` (`core/enums.py:107-117`). The same uncertainty is multiplied twice. Catalog §9.2 foresees only the evidence-kind factor.
* **Fix:** if confidence was not given explicitly (`draft.confidence is None`), `confidence_factor = 1.0`. For that, add `confidence_source: explicit|derived` to `Finding`. Values in §5.3 S1.

### ANL-02 — GEN-001 fires on child names invented by the pipeline
* **Type:** FP · **Severity:** major
* **Evidence:** `script0.js` (`claimed=.js, real=html_script`) and `obj1.js`/`obj6.js` (`real=pdf_js`). Adds +15 delivery to **every** HTML/SVG/HTA with inline script and every PDF with JS. `benign/index.html` 23 (suspicious). Affected: `onload.svg`, `sample.hta`, `openaction_js.pdf`, `obfuscated_names.pdf`, `smuggling.html`, `clickfix.html`, `invoice_openaction.pdf`.
* **Root cause:** `checks/gen/gen_001_extension_mismatch.py:95` (`".js": {JS, TEXT}`). The names come from `extractors/textual.py:93` (`script{i}.js`) and `extractors/binary.py:182` (`obj{id}.js`). Name-based deception checks (GEN-001..006) should not apply to synthetic names the user never sees.
* **Fix:** add `name_synthetic=True` to `ExtractionRecord` and have GEN-001..006 return `not_applicable` on these children. Stop-gap: add `HTML_SCRIPT` and `PDF_JS` to the `.js` table. Regression test: benign HTML with inline script → no GEN-001.

### ANL-03 — One-line / short PowerShell stagers are not evaluated at all
* **Type:** FN · **Severity:** major
* **Evidence:** `chains/stager.ps1` (`$k = @('AmsiUtils','amsiInitFailed')` + `IEX (New-Object Net.WebClient).DownloadString(...)`) → real type `text`, 0 points, `no_static_evidence`. SCR-003/004/005/008 `not_applicable`. For the same reason SCR-002 does not run on `sample.ps1_encoded.fixture`; only the generic STR-012 catches it.
* **Root cause:** `analyzers/typedetect/script_lang.py:115` (`best < 3 → text`). The extension hint is only a tie-breaker (`:118-119`). Catalog §6.2 defines it that way too, but the result is unacceptable: the most dangerous PS content is exactly the short cradle. The STR family has no download-execute counterpart.
* **Fix:** (1) If the claimed extension is a script language, give that language +2 points (catalog §6.2 update). (2) Run the "language-independent" subset of SCR-002/003/004/005/008 on the `text` type (`applies_to` += `text`). (3) Regression fixture: a one-line `IEX(...DownloadString(...))`.

### ANL-04 — `rule_ref` points ignore severity
* **Type:** score · **Severity:** major
* **Evidence:** SCR-011 **low** → 15, GEN-017 **medium** ("decodes to data") → 15, GEN-001 **medium** → 15, PE-019 **medium** (`DllRegisterServer`) → 20, LNK-004 medium → 15, HTM-004 medium → 20, OFF-016 medium → 15. That is why FPs have a large effect on the score.
* **Root cause:** `scoring/deterministic.py:_base` (`rule_ref` comes first, severity is not considered). The rule points in CL 11.3 were given for high/critical signals.
* **Fix:** §5.3 S3 (`medium ≤ 10`, `low ≤ 5`). Alternative: in the check metadata, `rule_ref` for the escalated level and `severity_default` for the base level.

### ANL-05 — A single high finding stays in the likely_benign band
* **Type:** score · **Severity:** major
* **Evidence:** `traversal.zip` 15 (ARC-001 high), `png_pe_polyglot.png` 18 (GEN-009 high), `injection_imports.exe` 11 (PE-010 high). Catalog §2: high = "strong indicator … not enough for Malicious on its own". But it should be enough for Suspicious.
* **Root cause:** `severity_default.high = 15` < band floor 20 (`core/enums.py:257-265`). The factors lower the points further.
* **Fix:** §5.3 S4 (`high_floor = 20`, written to `floor_reason`) and S9 (ARC-001 `rule_ref`).

### ANL-06 — GEN-017 counts a container's native encoding and binary noise as an "encoded blob"
* **Type:** FP · **Severity:** major
* **Evidence:** benign `summary_with_picture.rtf` (`\pict` hex → image) +15. `equation.rtf`/`ole2link.rtf`/`invoice_equation.rtf` (`\objdata` hex → data; plus `decoded child … type=ole_office`, the object RTF-001 extracted) +15. `bomb_20mb.zip` (deflate data "b64 blob 12299 chars → data") +15. Every RTF with a picture gets 15 points.
* **Root cause:** `checks/gen/gen_017_decoded_blob.py:140-200`: RTF `\objdata`/`\pict` ranges and the string view of binary artifacts are not excluded. **Every** decode child produced by an extractor (including the RTF object) is added to the evidence. A medium hit is returned even for a "data" result.
* **Fix:** exclude the RTF `\objdata`/`\pict`/`\bin` groups (the domain of RTF-001/OFF-013/014). Do not search for base64 in binary containers such as archives and images. Do not produce a hit if the decode result is `data/image/text` and the source is not text. Count only children originating from `GEN-017` in the child list. Change the medium title (ANL-22).

### ANL-07 — SCR-011 (e) counts normal PascalCase cmdlets as "mixed case obfuscation"
* **Type:** FP · **Severity:** major
* **Evidence:** `benign/maintenance.ps1`: `Invoke-WebRequest` → `techniques=1`, low, **15 points** → total 27 (suspicious). The canonical spellings `Invoke-WebRequest` (5 changes), `FromBase64String` (6) and `Start-Process` (3) are already near or above the ≥ 4 threshold.
* **Root cause:** `checks/scr/scr_011_string_obfuscation.py:34-36` (`_case_changes`) and `:57-59`. It looks at absolute letter-case transitions, not at deviation from the canonical spelling.
* **Fix:** a word identical to its canonical spelling (canonical list `OBF_KNOWN_CMDLET`) should not count. Count it as a technique if ≥ 3 letters differ from the canonical form. Also ANL-04 (low → ≤ 5).

### ANL-08 — HTM-009 counts `<script src=…js>` CDNs as an "executable download link" (catalog error)
* **Type:** FP · **Severity:** major
* **Evidence:** `benign/index.html`: `link=https://cdn.example.com/jquery-3.7.1.min.js` → HTM-009 medium (+8). Almost every web page triggers it.
* **Root cause:** the catalog's HTM-009 Logic says `href/src/action` + `.js`. The code follows it (`checks/htm/htm_009_executable_link.py`).
* **Fix (catalog + code):** count only `<a href>`, the `download` attribute, `<form action>`, `<iframe|embed|object src>`. Exclude `<script src>`, `<link href>` and `<img src>`. Count `.js` only with the `download` attribute.

### ANL-09 — GEN-007 fires high on an HTA file's own `<hta:application>` tag
* **Type:** FP · **Severity:** major (limited verdict effect since HTAs are already suspicious, +15 points)
* **Evidence:** `sample.hta.fixture`: `hta signature at offset 0xc` → high, +15 structure.
* **Root cause:** `checks/gen/_embedded.py:63-64` has HTA in the signature list. `scan_signatures` skips the primary type only for zip/ole (the `if sig.kind == "zip" and real in _ZIP_LIKE` block in `_embedded.py`). The primary HTA signature is by nature at an offset > 0.
* **Fix:** skip the `hta` signature when `real_type in {HTA, HTML}`. If an HTML contains `<hta:application>`, the type is already HTA.

### ANL-10 — An encrypted Office document comes out as "likely_benign"; `skipped:encrypted` is never produced
* **Type:** FN (visibility) / severity · **Severity:** major
* **Evidence:** `encrypted.doc` → OFF-016 medium 15, CMB-010 info → **likely_benign**, confidence moderate, no `encrypted` in `skipped_by_reason`.
* **Root cause:** `core/errors.py:106` defines `EncryptedContent` but no analyzer or check raises it (`analyzers/ole.py:103-115` only sets the `is_encrypted` flag). So the dependent checks count as `passed` and coverage looks like 100%. `scoring/deterministic.py:280-287` `_verdict` does not consider CMB-010.
* **Fix:** if `is_encrypted`, the VBA/OFF-dependent checks should return `skipped:encrypted` (catalog OFF-016). With a CMB-010 hit or an `encrypted` skip, if the band is likely_benign the verdict should be `inconclusive` with confidence `low` (03 §7.1 step 8 already foresees this).

### ANL-11 — Parent/child duplicate findings (families other than OFF)
* **Type:** evidence / explainability · **Severity:** major
* **Evidence:**
  * HTM-001/002/003 and GEN-017 in `*.html` + `script0.js`. `clickfix.html` `floor_reason=[HTM-003, HTM-003]`, `finding_stats` two criticals.
  * OFF-014 in `equation.rtf` + `Equation.3`.
  * GEN-014 in `ole10native.doc` + `test.exe`.
  * GEN-009 in the PNG + `<trailing@67>`.
  * STR-001/010 at ISO level are now `suppressed_by: STR-010` (self-reference).
  * OFF-001/002/CMB-001 ✅ fixed.
* **Root cause:** the catalog §5.1/§8.7 rule ("one observation → one finding, on the most specific artifact") is applied only in OFF (`checks/off/_common.py:has_vba_project_child`). HTML checks work on the text view, so they also see the content of inline scripts. Score dedup rescues the points but not the counts or the AI summary.
* **Fix:** a general "child duplicate" rule: if the evidence range lies entirely within a child's extraction range and the same check hit on the child, mark the parent finding with `suppressed_by=<child F-id>` (not the check ID). Make `floor_reason` unique. For HTM-001/002/003, when an `html_script` child exists, the HTML level should carry only evidence **outside** the script (e.g. the "Verify you are human" text).

### ANL-12 — An embedded PE (polyglot) is not extracted as a child
* **Type:** FN · **Severity:** minor (the GEN-009 finding already exists)
* **Evidence:** the `png_pe_polyglot.png` tree has `<trailing@67>` (unknown) but no PE child. The PE-* checks (signature, imports, packer) never run on the embedded PE. ✅ The ISO normal-part FP was fixed during the review (`gen_009_embedded_pe.py:37-41`).
* **Root cause:** the catalog says for GEN-009 "the match is extracted as a child (up to SizeOfImage or the next signature)". There is no extractor.
* **Fix:** an `embedded_pe` extractor at the GEN-009 offset (bounded by SizeOfHeaders + the end of the section raw data). Regression test: DLL inside an ISO/ZIP → no GEN-009; PNG + PE → GEN-009 + PE child.

### ANL-13 — The PDF auto-launch chain reaches 70 only thanks to an FP
* **Type:** score / FN · **Severity:** major
* **Evidence:** `chains/invoice_openaction.pdf` (`/OpenAction` JS `exportDataObject({cName:'invoice.exe', nLaunch:2})` + EmbeddedFile PE) = 70. 15 of the contributions come from the GEN-001 `obj1.js` FP. With the FP fixed: **55**. No critical finding.
* **Root cause:** the catalog has no "launch the embedded executable on open" combination for PDF. PDF-010 keeps it at high; catalog §2 (d)/(e) requires critical.
* **Fix:** §5.3 S6: a new CMB-011 "PDF auto action + exportDataObject/Launch + EXEC EmbeddedFile" → critical.

### ANL-15 — Matches in VBA/script code are labelled `static-string`
* **Type:** score / evidence · **Severity:** major
* **Evidence:** OFF-002/003/004, SCR-003/004/005 and HTM-003 evidence is all `static-string`. Yet the source is parsed and decompressed code. Catalog §3.2 intended `static-string` for "a random string in a binary file" (§9.2 rationale paragraph). `static-code` exists in the enum but is unused.
* **Root cause:** `checks/off/_common.py:100` (`kind=EvidenceKind.STATIC_STRING`), the `checks/scr/_common.py:327` default.
* **Fix:** in parsed code artifacts (`vba_source`, `script_group`, `html_script`, `pdf_js`, `cmdline`), pattern evidence should be `static-code` (1.0, confidence high). Keep `decoded-string` on decoded children.

### ANL-16 — GEN-020 `skipped:missing_dependency` on every artifact when there are no rules
* **Type:** explainability · **Severity:** minor
* **Evidence:** every report has `N checks skipped (missing_dependency N)`, one row per artifact in the MD "Coverage" table, AI limitations. Coverage 1–2% lower.
* **Root cause:** `checks/gen/gen_020_yara.py:111` `requires=("yara-python",)` is evaluated by the engine even when `yara_rule_dirs` is empty.
* **Fix:** `not_applicable` if `yara_rule_dirs` is empty (or `passed`, `yara_rules_evaluated=0`). If rules are given but the package is missing, a single warning per root. Group the MD table by `(check, reason)`.

### ANL-17 — On a dedup tie a critical finding shows 0 points
* **Type:** explainability · **Severity:** minor
* **Evidence:** `sample.ps1`: SCR-005 (critical) "0, counted under F-0002 (SCR-004 medium)".
* **Root cause:** `scoring/deterministic.py:210` (`key=(points, _neg_id)`).
* **Fix:** §5.3 S5.

### ANL-18 — Evidence-level suppression does not work on the same value formatted differently
* **Type:** FP (double counting) · **Severity:** minor
* **Evidence:** follina: OFF-010 `rels:Target=mhtml:http://…` vs STR-009 `mhtml:` → STR-009 +11.9 (catalog: OFF-010 suppresses it). lolbin_padding: LNK-004 `LNK.ICON_LOCATION=\\203…` vs STR-010 `\\203…pdf.ico`` ` `` → +4.8. webdav.url: WIN-001 does not suppress STR-010. unc.scf: WIN-002/STR-010. The verdict effect is small because of the floor or cap.
* **Root cause:** `pipeline/aggregate.py:suppress` (exact equality of `normalize_value(e.value)`). Specific checks write `field=value`, while STR writes the raw substring.
* **Fix:** define the suppression match as "the specific evidence value **contains** the generic evidence value" (normalised, at least 6 characters) or as an offset overlap within the artifact.

### ANL-19 — STR-001 counts member access in code as a domain
* **Type:** FP (IOC) · **Severity:** minor
* **Evidence:** `sample.vbs`: `sh.run` (`.run` gTLD) in the IOC list. A polluted indicator goes into the IOC export and the AI summary.
* **Root cause:** `checks/str/str_001_network_iocs.py:76` + `checks/str/_common.py:202-207` (`valid_tld`). No context check for script types.
* **Fix:** in script, VBA and html_script types, accept bare domains only inside a string literal. Or exclude the pattern `\w+\.(run|app|dev|…)\s*[\("' ]`.

### ANL-21 — The finding report has no FP note or base severity rationale
* **Type:** explainability · **Severity:** major (violates catalog §1 principle 5)
* **Evidence:** the MD/HTML finding blocks (§6 item 1).
* **Root cause:** `CheckSpec` has no `fp_note`/`rationale` field. The information lives in the module docstrings (e.g. `off_002_autoexec_macro.py` "FP: medium – corporate macros use Workbook_Open").
* **Fix:** move the "Why" and "FP" parts of the docstring into the metadata and show them in the finding block. Add `fp_note` to the JSON schema.

### ANL-22 — CMB evidence, VBA line context and per-finding score contribution
* **Type:** explainability · **Severity:** minor
* **Evidence:** §6 items 2, 3, 4, 5, 9.
* **Fix:** a one-line summary of the cited findings in CMB evidence; `Module:Line` + the defanged line in VBA/script evidence; a "Score contribution" line in the finding block; check titles in the console rationale; fix the GEN-017 medium title and the PDF-010 evidence label.

### ANL-23 — Evidence and naming errors
* **Type:** evidence · **Severity:** minor
* **Evidence:**
  * (1) The STR-010 UTF-16 value ends with `` ` ``: the ExtraData block size `0x0060` was taken for a character.
  * (2) HTM-006's evidence runs past the attribute's closing quote and contains `"><script>var m = …`.
  * (3) The ZIP child appended to an LNK is named `<lnk_cmdline@288>` (it is appended data, not the command line).
  * (4) OFF-020's lure evidence has `location=None` but `offsets=[1538]`; it is unclear what the offset is relative to.
* **Fix:** use the LNK structural boundaries for UTF-16 string extraction (the evidence fields should come from the LNK model); cut the HTM-006 regex at the quote boundary; rename the appended-data extractor to `<lnk_appended@off>`; `location.path=word/document.xml` for OFF-020.

### ANL-24 — The NET-006 fixture expectation does not match the catalog
* **Type:** FN (test) · **Severity:** minor
* **Evidence:** `net/reflective_loader.exe` has an SMTP host/port/e-mail in `#US`, but no `SmtpClient`/`NetworkCredential` MemberRef → NET-006 passed. The code matches the catalog. The fixture recipe in catalog §11.3 and `build_fixtures.py` are incomplete.
* **Fix:** add a `("System.Net.Mail", "SmtpClient", ".ctor")` MemberRef to the fixture and write a positive test.

### ANL-25 — XLM Auto_Open + veryHidden macro sheet stays at 28
* **Type:** severity · **Severity:** minor
* **Evidence:** `xlm_hidden.xls`, `chains/xlm_autoopen.xls` = 28.
* **Fix:** §5.3 S7. In addition (NEXT), a structure/low check for DOCTYPE/external entities in OOXML parts (`xxe.docx`) could be considered. Office does not write DOCTYPE.

### ANL-27 — The ELF rootkit + reverse shell profile scores low
* **Type:** score · **Severity:** minor
* **Evidence:** `rwx_preload.so` 25 (ELF-004 6, ELF-007 8.9, ELF-001 10).
* **Fix:** ANL-01 + §5.3 S8. Later, a CMB for ELF (preload + reverse shell → critical) could be considered.

### ANL-28 — Catalog §9.2 evidence factors contradict 03 §7.2 and `weights.toml`
* **Type:** score (document) · **Severity:** minor
* **Evidence:** §9.2: `0.8 / 0.6 / 0.4`. `weights.toml`: `1.0 / 0.7 / 0.5`.
* **Fix:** align the §9.2 text with 03. Also state that the confidence factor applies only to explicit confidence (ANL-01).

### ANL-30 — ATT&CK mapping fixes
* **Type:** evidence (ATT&CK) · **Severity:** minor
* **Evidence and fix:**
  * OFF-001 `T1137` (Office Application Startup = persistence): the presence of a macro is not persistence. Only `T1059.005` should remain.
  * OFF-002 `T1137.001` (Office Template Macros): AutoOpen inside a document is not template persistence. It should be `T1204.002` + `T1059.005`. `T1137.001` belongs to OFF-018 (writing Normal.dotm).
  * ARC-003 `T1553.005` (MOTW bypass) fits only containers that do not propagate MOTW, such as ISO/IMG/VHD and 7z/RAR. Remove it for ZIP.
  * ARC-005 `T1499.004`: a zip bomb targets the analysis infrastructure. `T1027` (or no technique) is more accurate. The ATT&CK fields in the catalog should be updated at the same time.

*(ANL-14 and ANL-20 were folded into ANL-01/04/05. ANL-26 became invalid during the review. The numbers are kept for traceability.)*

---

## 8. Reproduction

```bash
cd malscope
python tests/fixtures/build_fixtures.py --out /tmp/an_fx
python tests/fixtures/build_calibration.py --out /tmp/an_cal
PYTHONPATH=src python -m malscope scan /tmp/an_fx  --no-ai -q --json /tmp/an_fx_json
PYTHONPATH=src python -m malscope scan /tmp/an_cal --no-ai -q --json /tmp/an_cal_json
```

Recommendation: run `build_calibration.py` in CI as a "calibration gate" test. Expect a score < 20 for every `benign/*` (except the auto-exec macro) and ≥ 70 for every `chains/*`. That way regressions after the ANL fixes become visible.
