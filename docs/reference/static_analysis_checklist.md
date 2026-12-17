# Extension-Independent Static Malware Analysis: Unified Checklist and End-to-End Workflow

> **Version:** v1.0 (unified final document) · **Date:** 2026-10-29 · **Default TLP:** TLP:CLEAR (document); cases carry their own TLP
> **Source drafts:** Malware Analyst (SOC/DFIR triage), Cybersecurity Researcher (CTI / Detection Engineering), Reverse Engineer (code-level static analysis) + three cross reviews
> **Scope:** Static analysis for **any file** that arrives, whatever its extension. For defence and analysis purposes only; it does not include producing exploits, malicious code or bypass techniques.

---

## Contents

0. Purpose, scope and usage (L1/L2/L3, the [S]/[E]/[D] boundary)
1. Golden rules, safe environment and OPSEC
2. End-to-end workflow (layered model, CTI track, recursive loop, Mermaid diagram)
3. L1 triage checklist (hashes, real type, magic table, polyglots, entropy, strings, YARA/capa, signatures, passive TI)
4. File type matrix (L2) and RE deep-dive notes
5. Toolchain by language / compiler ecosystem
6. L3 reverse engineering
7. IOC extraction, normalisation and quality
8. CTI: clustering, similarity, attribution and false flags
9. Current delivery trends 2025-2026
10. Detection rule production (YARA/YARA-X, Sigma, Suricata) and the quality gate
11. Verdict, risk scoring and confidence
12. Escalation triggers and two-way handover packages
13. Reporting templates, TLP 2.0, STIX 2.1 / MISP sharing
14. Appendices (quick triage card, suspicious API sets, tool matrix, common mistakes, items to verify)
15. Contributors and the review process

---

## 0. Purpose, Scope and Usage

### 0.1 Purpose

To bring any incoming file to a fast, repeatable and defensible verdict **without executing it**, and to hand it over to RE, dynamic analysis or the CTI/detection track at the right point when needed. Static analysis does not declare a file "clean". It only says "no malicious evidence was found within this scope", and it says so together with a confidence level.

### 0.2 Layered usage model

| Level | Who | Target time | Scope | Output |
|---|---|---|---|---|
| **L1 Triage** | SOC L1/L2 | 10-15 min (at most 30 min) | Sections 1 + 3: safe handling, hashes, real type, exact-hash TI (internal telemetry first), YARA/capa, signatures, quick type-specific tools (`oleid`, `pdfid`, DIE, LnkParse3) | First verdict + risk score or an escalation decision |
| **L2 Type-specific static** | Malware analyst | 1-8 hours | Sections 4 + 5 + 7: type-specific checklist, deobfuscation, child artifacts, IOC quality, config extraction for known families | Report (SOC), IOC set, escalation package |
| **L3 Reverse engineering** | Reverse engineer | Time-boxed: config/IOC goal 4-8 hours; full capability map 1-3 days; go/no-go at hour 4 for a virtualised protector | Section 6: unpacking, library separation, deobfuscation, crypto/config, capability verification | IDB/GZF, extractor script, protocol specification, YARA candidates, return package |
| **CTI / Detection track** (parallel, **triggered**) | Threat researcher / detection engineer | Days/weeks | Sections 8 + 10 + 13: clustering, attribution, rule production and QA, sharing | Cluster record, rules, MISP/STIX, CTI report |

> The CTI track does not run for every sample. Its triggers are defined in Section 10.1 (new family/variant, existing rules do not catch it, targeted campaign, ISAC sharing). **No attribution is done** in SOC triage.

### 0.3 The static / emulation / dynamic boundary

Every tool in this document carries a label. The label also determines with which **evidence kind** a finding is written to the report.

| Label | Definition | Example tools | Reporting |
|---|---|---|---|
| **[S] Static** | The file is only read and parsed. No code belonging to the sample is executed. | `file`, DIE, pefile, oletools (olevba/oleid/oleobj/rtfobj), pdfid, pdf-parser, LnkParse3, capa, YARA, FLOSS (static mode), Ghidra/IDA (disassembly), dnSpyEx (decompile), jadx | `static-*` evidence kind |
| **[E] Emulation / semi-dynamic** | A part of the sample (a function, script, shellcode, macro) is executed in a controlled way in an emulator or interpreter. Network and file access are off, there is a step limit. | box-js (really executes the script inside a Node VM), SpiderMonkey, ViperMonkey (effectively unmaintained since 2023), XLMMacroDeobfuscator, scdbg, Speakeasy, Qiling, Unicorn, unipacker, flare-emu, Dumpulator, FLOSS decoded-string emulation, the technique of "replacing `IEX`→`Write-Output` and running only the decode step" | `emulated` evidence kind; declared in the report's "Scope and method" section |
| **[D] Dynamic** | The sample is executed on a real operating system or hooked so that memory is dumped. | Sandboxes (CAPE etc.), x64dbg, Frida, Exe2Aut (dumps the script by running the sample), steps that invoke the target application such as `hh.exe -decompile` (in an isolated VM) | Outside the scope of this document; only an escalation target |

> **Rule:** A finding from an [E]-labelled step is not written in the report as "static". The report template's "Scope and method" field lists which steps were [S] and which were [E] (Section 13).

### 0.4 How to read the document

- **Checklists** use the `- [ ]` format. Each item has this structure: **What is checked** · *Why it matters* · **Tool** (labelled) · **ATT&CK** (only at L2 and above).
- ATT&CK mappings follow the naming of the Enterprise matrix v17+ (e.g. T1574.002 is now under T1574.001 "DLL", T1204.004 Malicious Copy and Paste was added). A static finding only shows **capability**. The report says "capability present" rather than "observed".
- Tabular references (magic bytes, API sets, tool matrix) appear **once** in the document. Other sections refer to them.

---

## 1. Golden Rules, Safe Environment and OPSEC

### 1.1 Golden rules

| # | Rule | Why |
|---|---|---|
| G1 | **Never open, run or preview the sample on the host machine.** This includes the Explorer preview pane, Outlook preview, Quick Look and thumbnail generation. | Preview handlers (Office, PDF, SVG, LNK icons) can execute code or leak the NTLM hash. |
| G2 | **Hash first.** The SHA256 is taken before any operation that touches the file. | Ensures evidence integrity. It is also the key for all subsequent TI lookups. |
| G3 | **Do not trust the extension.** The type is determined by validating content and structure. | The extension is under the attacker's control: double extensions, RTLO, extension-less blobs, polyglots (T1036.007, T1036.002, T1036.008). |
| G4 | **Passive first, then active.** Order: internal telemetry → hash lookup → local static analysis → private sandbox → (last, and only if approved) public sharing. | When targeted samples are uploaded to a public service, the actor learns they have been detected; organisation data can also leak. |
| G5 | **Capability ≠ behaviour.** A static finding says "can", not "did". | Dead code, fake imports and decoy strings lead to wrong TTP assignments. |
| G6 | **Static analysis does not say "clean".** It only says "no evidence was found", and confidence is added to the verdict. | Packers, encryption and staged payloads limit static visibility. |
| G7 | **Recursive analysis and the hash chain.** Every extracted sub-object starts again from L1 as a new sample. The parent → child SHA256, offset and extraction method are recorded. | Modern chains have 3-7 layers (e.g. EML → HTML → ZIP → LNK → PS1 → .NET loader → shellcode → RAT). |
| G8 | **Every finding is recorded with its source:** tool, version, command, UTC time, offset. | Needed for reproducibility, peer review and legal proceedings. |
| G9 | **IOCs are shared defanged** (`hxxps://evil[.]com`, `1.2.3[.]4`). A machine-readable attachment is provided separately. | Prevents accidental clicks and automatic link previews. |
| G10 | **Attribution is the last, most cautious and optional step.** | Code/infrastructure sharing, leaked builders and deliberate false flags are common. Response does not wait for attribution. |

### 1.2 Analysis environment

- [ ] **An isolated analysis VM is used.** *Why:* Prevents contamination of the host and the corporate network. **Tool:** [S] FLARE-VM (Windows), REMnux (Linux), Tsurugi; a hypervisor with snapshots (VirtualBox/VMware/KVM).
- [ ] **Network mode is host-only or off.** If needed, fake services (INetSim, FakeNet-NG) are used. *Why:* Even in static analysis some tools, or accidentally opened documents (remote template, UNC icon), can connect out.
- [ ] **A clean snapshot** is taken before the analysis and reverted after it. *Why:* Prevents residue and cross-contamination.
- [ ] **Shared folders, clipboard, drag&drop and USB passthrough are off.** *Why:* These are the most common leak paths other than VM escape.
- [ ] **No corporate credentials, VPN, SSO tokens or browser sessions in the VM.** *Why:* Nothing should be left for a credential stealer to grab.
- [ ] **AutoPlay/AutoRun, automatic ISO/VHD mounting, the preview pane and thumbnail generation are off in the analysis VM.** *Why:* Even "looking" at a file can be a trigger.
- [ ] **On Linux a non-root user and `ro,noexec` mounts are used.** *Why:* Reduces the risk of accidental execution and writes.
- [ ] **Platform mismatch is exploited:** Windows samples are parsed on Linux (REMnux) where possible. *Why:* Provides an additional security layer.
- [ ] **Tool and signature database versions are recorded** (IDA/Ghidra, capa rules, YARA rule commit, DIE db) and written to `analysis_env.txt`. *Why:* Different versions give different results.
- [ ] **A standard working directory is used:** `sample/`, `extracted/`, `unpacked/`, `scripts/`, `idb/`, `notes/`, `iocs/`. Every extracted item is written to a **separate, empty** directory. Scripts you write are kept outside the sample directory. *Why:* Prevents getting lost in multi-layer samples and eases team handover. Running an interpreter from the sample directory (a planted `json.py`, for instance) is also risky.
- [ ] **Old/special versions of tools are installed separately and in isolation** (e.g. 7-Zip 9.34-15.05 for NSIS script extraction). *Why:* Old versions themselves have vulnerabilities.

### 1.3 Sample transport, storage and chain of custody

- [ ] **The sample is transported in an encrypted archive** (7-Zip AES-256, industry-standard password `infected`). *Why:* Prevents AV and e-mail gateways from deleting the sample and prevents accidental opening.
- [ ] **The file name is defanged** (`<sha256>.bin` or `invoice.pdf.exe_`). Metadata is kept in a separate JSON (original name, source, time). *Why:* Prevents double-clicking and eases deduplication. **Tool:** [S] MWDB, Viper or a simple directory structure.
- [ ] **The repository is on a `noexec` volume, has an AV exclusion defined and is ACL-restricted to the analyst group.** *Why:* Prevents accidental execution, the AV corrupting the sample and unauthorised access.
- [ ] **Source information is recorded:** ticket number, host, user, original path, collector, collection method, UTC time. *Why:* Needed for the legal admissibility of the evidence and for the IR timeline. **Tool:** TheHive, ServiceNow, Jira.
- [ ] **The hash at collection time matches the hash at analysis time.** The original copy is stored unmodified and all analysis is done on a working copy. *Why:* Checks for corruption or manipulation during transfer. **Tool:** [S] `sha256sum`, `Get-FileHash`.
- [ ] **Every change of hands is logged** (who, when, why). *Why:* Auditability.
- [ ] **The download source is recorded:** the Zone.Identifier ADS (ZoneId, ReferrerUrl, HostUrl) and macOS `com.apple.quarantine` / `kMDItemWhereFroms`. *Why:* The download URL is a valuable IOC. The absence of MOTW also raises a T1553.005 suspicion. **Tool:** [S] `Get-Item -Stream *`, `streams.exe`, `xattr -l`, `mdls`.
- [ ] **A targeting assessment was done:** Does the file contain the organisation name, employee names, internal domains, internal IPs, personal data (PII) or a special lure? *Why:* Public upload of a targeted sample is forbidden (or needs senior approval). PII in the file directly affects the sharing decision (KVKK/GDPR). **Tool:** [S] grep for organisation keywords with `strings`/FLOSS.
- [ ] **TLP and sharing restrictions were set up front** (customer contract, NDA, PAP). *Why:* Once a file is uploaded to VT it practically cannot be undone.

### 1.4 OPSEC rules

| # | Rule | Why |
|---|---|---|
| OP-1 | **Default behaviour: hash lookups only.** A hash lookup creates no submission and does not disclose the file content. The risk starts with an **upload** (first_submission becomes visible and the file becomes downloadable by subscribers). | Targeted actors monitor their own samples on VT and in sandboxes (Livehunt/Retrohunt, public feeds). |
| OP-2 | **Content is checked before an upload:** is there customer data, an internal document, credentials, an internal hostname? If an upload is needed, the order is: on-prem sandbox (CAPE) → a commercial private tenant → approved and justified public sharing. | Uncontrolled disclosure cannot be undone. |
| OP-3 | **Do not connect to the C2 from an analyst IP.** Do not visit it with `curl` or a browser and do not resolve it via DNS. If active interaction is needed, it is done only with IR approval and through an approved, non-attributable research egress. This rule also applies to an RE analyst's wish to "test" the C2 protocol. | The analyst/organisation IP shows up in the actor's logs. The actor changes infrastructure or turns on the target. |
| OP-4 | **C2 domains are not resolved through the corporate DNS resolver.** | Produces FP alarms in your own SIEM; organisation information leaks into pDNS. |
| OP-5 | **Private/unlisted mode is used on urlscan.io and similar services.** The victim token and e-mail address in the URL are removed first. | Public scans are visible to everyone; victim information leaks and the actor gets an "opened" signal. |
| OP-6 | **RE tool telemetry is turned off.** IDA **Lumina** push is kept off (or a private Lumina is used). Plugins that do automatic VT lookups/uploads (VT plugins for IDA/Ghidra/x64dbg) are turned off. Symbol server requests (Microsoft symbol server, debuginfod) are taken offline. Cloud features of Binary Ninja and similar tools are disabled for targeted samples. | These tools can leak the existence of the analysis and sample details to third parties by sending function metadata, hashes or module names. |
| OP-7 | **Network and file hooks in emulation make no real calls.** Speakeasy/Qiling/box-js network stubs are kept off, and the VM network is still isolated. | [E] steps also execute sample code. |
| OP-8 | **All TI lookups used are written to the case log** (service, time, queried value). | Auditability and retrospective analysis after an OPSEC breach. |
| OP-9 | **Sharing timing and takedown decisions are coordinated with the IR lead.** Public sharing and abuse/takedown notices (registrar, hosting, Telegram, Cloudflare, certificate revocation with the CA) fall under this. | Early sharing or takedown loses visibility; late takedown causes damage. |
| OP-10 | **Rules that reveal a targeted detection capability are kept at TLP:AMBER or more restrictive.** | The actor can read the rule and evade it. |

---
## 2. End-to-End Workflow

### 2.1 Layered model

1. **Intake and OPSEC** (Section 1): The sample is taken into the isolated environment, chain of custody is opened, hashes are computed, targeting and TLP are determined.
2. **L1 Triage** (Section 3): The real type is detected, then internal telemetry, exact-hash TI, YARA/capa and signature checks are done. The result is a **first verdict**.
   - If it is a known, well-documented family, the **fast path** is followed: the config is extracted with an existing extractor (Section 6.8), IOCs are collected (Section 7) and a verdict is given (Section 11).
3. **L2 Type-specific static analysis** (Sections 4-5): The file type matrix and the ecosystem toolchain are applied, deobfuscation is done and child artifacts are extracted.
4. **L3 RE** (Section 6): Entered only if there is an escalation trigger (Section 12). Time-boxed.
5. **Verdict, risk score and confidence** (Section 11) are determined. Depending on the result there are three paths: close, take action (block/hunt/IR) or escalate.
6. **CTI / Detection track** (Sections 8, 10): Runs in parallel and on triggers. Clustering, rule production and sharing are in this track.
7. **Reporting and sharing** (Section 13): The report is written for the target audience, TLP is applied, MISP/STIX sharing and the feedback loop are run.

### 2.2 Recursive sub-file loop

Every child extracted at any step returns to L1 (3.1 hashes) as **a new sample**. Children include: archive content, OLE streams, PDF embedded files, ISO/VHD content, decoded base64 blobs, .NET resources, overlays, unpacked layers, decrypted shellcode, HTML smuggling blobs and payloads appended to an LNK.

A **layer record** is kept for every child:

| Field | Example |
|---|---|
| Child SHA256 | `ab12…` |
| Parent SHA256 | `9f3e…` |
| Layer no. | 3 |
| Location | resource `RCDATA/101/1033`, file offset `0x1A400`, overlay offset, OLE stream path |
| Extraction method | tool + version + command (e.g. `pyinstxtractor-ng`, `upx -d` succeeded/failed, CyberChef recipe) |
| Key / parameter | XOR `0x5A`, RC4 key, source of the AES-CBC key/IV |
| Evidence kind | `static-*` / `emulated` |

At the end of the report an **artifact tree** is produced from these records (see the Section 13 template). The same tree is converted into MISP object relations (`contains`, `drops`, `downloads`) and STIX `relationship` objects.

### 2.3 Flow diagram

```mermaid
flowchart TD
    A["Intake and OPSEC<br/>isolated VM, CoC, hashes, targeting, TLP"] --> B["L1: Real type detection<br/>magic, structure, polyglot, entropy"]
    B --> C["L1: Internal telemetry, then exact-hash TI<br/>no upload"]
    C --> D["L1: Strings/FLOSS, YARA, capa, signature"]
    D --> E{"Known and documented family?"}
    E -- Yes --> F["Fast path: config via an existing extractor"]
    E -- No --> G["L2: Type-specific checklist<br/>Sections 4 and 5"]
    G --> H["L2: Deobfuscation, extraction<br/>S or E labelled"]
    H --> R{"Was a child artifact produced?"}
    R -- Yes --> RC["Layer record: parent-child SHA256,<br/>offset, method, key"]
    RC --> B
    R -- No --> I["IOC extraction, normalisation, FP filter<br/>Section 7"]
    F --> I
    I --> J["Verdict, risk score, confidence<br/>Section 11"]
    J --> K{"Is there an escalation trigger?<br/>Section 12"}
    K -- RE --> L["L3 RE: unpack, deobf, crypto/config,<br/>capability verification, time-box"]
    L -- "New layer" --> RC
    L -- "Return package" --> J
    K -- Dynamic --> M["Dynamic analysis team<br/>outside the scope of this document"]
    M -- "Behavioural finding" --> J
    K -- No --> N["Reporting and sharing<br/>SOC, Management, CTI; TLP; MISP/STIX"]
    J -. "Trigger: new family, targeted, no rule" .-> P["CTI track: clustering, attribution<br/>Section 8"]
    P --> Q["Detection rule production and QA<br/>Section 10"]
    Q --> N
    N --> FB["Feedback loop: rule hits/FPs,<br/>retrohunt, collection requirement"]
```

---

## 3. L1 Triage Checklist

> There is no ATT&CK column at L1. The goal is to reach a first verdict or an escalation decision in 10-15 minutes. Fuzzy-hash pivots, AV label normalisation and clustering are L2/CTI work.

### 3.1 Hash set (single canonical list)

Hashes are **computed** at L1. Their **interpretation** for clustering is done in Section 8.

| Hash / identifier | When | Purpose | Tool |
|---|---|---|---|
| **MD5, SHA1, SHA256** | Every file | Universal search key. SHA256 is the primary ID; MD5/SHA1 are kept for legacy TI and EDR compatibility. | [S] `sha256sum`, `Get-FileHash`, `rhash`, HashMyFiles |
| SHA512 | Optional | Required by some legal processes. | [S] `sha512sum` |
| **ssdeep** (CTPH) | Every file | Near-content similarity. | [S] `ssdeep` |
| **TLSH** | Every file (at least ~50 bytes) | Structural similarity and a distance score. | [S] `tlsh`, py-tlsh |
| **imphash** | PE | Import table similarity. | [S] `pefile` |
| **Rich header hash** | PE (MSVC) | Build environment fingerprint. | [S] `pefile`, `richprint` |
| **Authentihash** | Signed PE | Hash of the signed area; tracking certificate abuse. | [S] `sigcheck -h`, `osslsigncode` |
| vhash, icon dhash | PE (on the VT side) | Structure and icon similarity. | VT |
| **.NET TypeLib GUID, MVID, TypeRef hash** | .NET | Project and build identity. | [S] `dnfile`, `monodis` |
| **telfhash** | ELF | The imphash equivalent for ELF. | [S] `telfhash` |
| **gimphash** | Go (PE/ELF) | Go package/function similarity. | [S] gimphash, MalwareBazaar |
| Mach-O symhash | Mach-O | Import similarity. | VT, custom script |
| APK certificate SHA256 | APK | Developer identity. | [S] `apksigner verify --print-certs` |

- [ ] All hashes in the table above that fit the file type were computed and written to the case record.
- [ ] The file size was noted. *Why:* A very small file may be a downloader/stager/script. A file over 100 MB carries a suspicion of **binary padding/pumping** done to exceed AV/sandbox limits (T1027.001). Such a file is trimmed with [S] `debloat` (Squiblydoo) before analysis, and the trimmed copy is hashed separately.

> **Clustering hashes are meaningless on a packed layer.** imphash, Rich hash and TLSH values must be computed separately for the unpacked layer.

### 3.2 File name and external metadata

- [ ] **Double extensions, RTLO (U+202E), long whitespace padding, Unicode homoglyphs, `.scr`/`.pif`/`.com` were checked.** *Why:* A social engineering indicator that can be used as a behavioural IOC. **Tool:** [S] `ls -b`, `xxd`, Python `repr()` / `unicodedata`.
- [ ] **MOTW / quarantine xattr and the source URL were recorded** (see 1.3).
- [ ] **File system timestamps (MACB) were noted.** Remember that they can be manipulated (timestomping, T1070.006). **Tool:** [S] `stat`, MFT parser.

### 3.3 Real type detection

- [ ] **The magic bytes (first 16-64 bytes) were read.** *Why:* The primary evidence of the type. **Tool:** [S] `xxd | head`, `hexdump -C`, HxD, ImHex, 010 Editor.
- [ ] **`file -k`, TrID and Magika were run together.** If the results conflict, they were verified by hand. *Why:* Reduces the risk of a single tool being wrong. **Tool:** [S] `file -k`, `trid`, `magika`.
- [ ] **Compiler, linker, packer, protector, installer and SFX detection was done with Detect It Easy.** *Why:* Determines the analysis path. Installer/PyInstaller detection is evaluated **before** the packer decision (as with a UPX-packed PyInstaller). **Tool:** [S] `diec -d -e`.
- [ ] **The extension was compared with the content** (`.pdf` but `MZ`, `.jpg` but `PK`, `.doc` but RTF). *Why:* A mismatch is a strong suspicion signal; not a verdict on its own.
- [ ] **Polyglot and embedded format checks were done.** Does the file fit more than one valid format (PDF+ZIP, JPEG+JAR/ZIP, HTA+PE, PNG+HTA)? Is there a magic at an offset > 0? *Why:* Polyglots evade gateway parsers: while one parser says "clean PDF", another sees the ZIP payload. **Tool:** [S] `binwalk`, `unblob`, `polyfile`, DIE (overlay), a magic scan at all offsets with YARA.
- [ ] **Overlay and trailing data were checked.** Is there data after the format end (PE last section, ZIP EOCD, JPEG `FF D9`, PNG `IEND`, GIF `3B`)? *Why:* An embedded payload or config can be stored here. **Tool:** [S] `pefile.get_overlay()`, DIE, `binwalk`.
- [ ] **A corrupt or truncated file check was done.** *Why:* Tools give misleading results on partial downloads or carved artifacts. **Tool:** [S] pefile warnings, `pdfid`, `olefile`, `qpdf --check`.

#### 3.3.1 Magic byte reference (single table, in on-disk byte order)

All values are given **in on-disk byte order**, as they appear in a hex dump and in YARA `{ }` arrays. The name of the numeric constant is given separately.

| On-disk bytes (hex) | ASCII / note | Offset | Type | Routing |
|---|---|---|---|---|
| `4D 5A` | `MZ`; `PE\0\0` at the `e_lfanew` position | 0 | PE (EXE/DLL/SYS/SCR/CPL/OCX/EFI; `.xll` is also a DLL) | 4.1 |
| `7F 45 4C 46` | `\x7fELF` | 0 | ELF (including `.so`, `.ko`) | 4.3 |
| `CF FA ED FE` | `MH_MAGIC_64 = 0xFEEDFACF` (little-endian x86_64/arm64) | 0 | Mach-O 64-bit | 4.4 |
| `CE FA ED FE` | `MH_MAGIC = 0xFEEDFACE` (little-endian) | 0 | Mach-O 32-bit | 4.4 |
| `FE ED FA CF` / `FE ED FA CE` | Big-endian Mach-O (PPC; rare) | 0 | Mach-O | 4.4 |
| `CA FE BA BE` | `FAT_MAGIC` (big-endian on disk). **Collides with Java class.** See the note below for the distinction. | 0 | Universal (fat) Mach-O **or** Java `.class` | 4.4 / 4.18 |
| `CA FE BA BF` | `FAT_MAGIC_64` | 0 | Universal Mach-O (64-bit offsets) | 4.4 |
| `D0 CF 11 E0 A1 B1 1A E1` | OLE2/CFB | 0 | DOC/XLS/PPT, MSI, MSG | 4.6 / 4.14 / 4.23 |
| `50 4B 03 04` | `PK..` (`50 4B 05 06` empty archive, `50 4B 07 08` spanned) | 0 (or embedded) | ZIP-based formats; the subtype is distinguished with the table in 3.3.2 | 3.3.2 |
| `25 50 44 46` | `%PDF`; can be anywhere within the first 1024 bytes | 0-1024 | PDF | 4.8 |
| `7B 5C 72 74` | `{\rt`. Word does not require `{\rtf`; `{\rt` is enough. Malicious RTFs use this deliberately; `{\rt` is used in YARA. | 0 | RTF | 4.7 |
| `E4 52 5C 7B 8C D8 A7 4D AE B1 53 78 D0 29 96 D3` | OneNote section `guidFileType` = `{7B5C52E4-D88C-4DA7-AEB1-5378D02996D3}`. The first 8 bytes (`E4 52 5C 7B 8C D8 A7 4D`) are enough in YARA. | 0 | OneNote `.one` | 4.9 |
| `4C 00 00 00 01 14 02 00 00 00 00 00 C0 00 00 00 00 00 00 46` | HeaderSize `0x4C` + LinkCLSID `{00021401-0000-0000-C000-000000000046}`. Checking only `L\0\0\0` produces FPs. | 0 | Windows LNK | 4.10 |
| `43 44 30 30 31` | `CD001` | 0x8001 (also 0x8801, 0x9001) | ISO 9660 (may come with UDF) | 4.11 |
| `63 6F 6E 65 63 74 69 78` | `conectix`; the footer is at the end of the file (a dynamic VHD has a copy at offset 0) | Last 512 bytes | VHD | 4.11 |
| `76 68 64 78 66 69 6C 65` | `vhdxfile` | 0 | VHDX | 4.11 |
| `6B 6F 6C 79` | `koly` trailer | 512 bytes from the end | Apple DMG (UDIF) | 4.4 / 4.11 |
| `78 61 72 21` | `xar!` | 0 | XAR (macOS `.pkg`) | 4.4 |
| `52 61 72 21 1A 07 00` / `52 61 72 21 1A 07 01 00` | `Rar!` v4 / v5 | 0 | RAR | 4.12 |
| `37 7A BC AF 27 1C` | `7z` | 0 | 7-Zip | 4.12 |
| `4D 53 43 46` | `MSCF` | 0 | CAB (`.onepkg` is also a CAB) | 4.12 |
| `1F 8B` | gzip | 0 | GZIP (including npm `.tgz`) | 4.12 / 4.24 |
| `FD 37 7A 58 5A 00` / `42 5A 68` | XZ / BZIP2 | 0 | Compressed stream | 4.12 |
| `75 73 74 61 72` | `ustar` | 0x101 | TAR | 4.12 |
| `49 54 53 46` | `ITSF` | 0 | CHM | 4.20 |
| `64 65 78 0A 30 ?? ?? 00` | `dex\n0NN\0` (035, 037-040 in production; 041 is an **experimental** container format in Android 16, not expected in production code; use the `dex\n0` prefix for all versions) | 0 | Android DEX | 4.19 |
| `46 61 73 64 55 41 53` | `FasdUAS` | 0 | Compiled AppleScript `.scpt` | 4.5 |
| `?? ?? 0D 0A` | 2-byte version magic + `\r\n` | 0 | Python `.pyc` (the magic gives the Python version) | 5 |
| `68 73 71 73` / `73 71 73 68` | `hsqs` (LE) / `sqsh` (BE) | 0 / embedded | SquashFS | 4.26 |
| `55 42 49 23` | `UBI#` | 0 / embedded | UBI | 4.26 |
| `27 05 19 56` | U-Boot uImage | 0 / embedded | Firmware | 4.26 |
| `89 50 4E 47 0D 0A 1A 0A` / `FF D8 FF` / `47 49 46 38` | PNG / JPEG / GIF | 0 | Image | 4.25 |
| `3C 3F 78 6D 6C` | `<?xml` | 0 (after a BOM) | XML. Look at the root element: `<svg` (SVG), `<MMC_ConsoleFile` (MSC), `<libraryDescription` (`.library-ms`), `<searchConnectorDescription`, `<AppInstaller` | 4.15 / 4.16 / 4.17 / 4.22 |
| `3C 73 76 67` / `3C 21 44 4F 43` / `3C 68 74 6D 6C` | `<svg` / `<!DOC` / `<html` | 0 (after a BOM and whitespace) | SVG / HTML / HTA | 4.22 / 4.21 / 4.5 |
| `5B 49 6E 74 65 72 6E 65 74 53 68 6F 72 74 63 75 74 5D` | `[InternetShortcut]` | 0 | `.url` | 4.17 |
| `5B 53 68 65 6C 6C 5D` | `[Shell]` | 0 | `.scf` | 4.17 |
| `23 21` | `#!` | 0 | Shebang script | 4.5 |
| `FF FE` / `FE FF` / `EF BB BF` | UTF-16LE / UTF-16BE / UTF-8 BOM | 0 | Text; may be a script | 4.5 |
| No fixed magic | `Received:`, `From:`, `MIME-Version:`, `Return-Path:` headers | 0 | EML (MIME) | 4.23 |
| `04 00 00 00` (typical) | Chromium Pickle header + JSON index. **Electron `.asar` is not ZIP.** | 0 | Electron asar | 5 |

**The `CA FE BA BE` distinction rule:** Look at the big-endian DWORD at offset 4.
- For a **fat Mach-O** this field is `nfat_arch`: a small number (in practice below 20).
- For a **Java class**, offsets 4-5 are the minor and offsets 6-7 the major version. The major is ≥ 45 (`0x2D`); Java 8 = 52, Java 21 = 65.

`file` occasionally gets this distinction wrong, so the check should also be done by hand.

#### 3.3.2 ZIP (`PK`) subtype distinction

| Present in the content | Type | Routing |
|---|---|---|
| `[Content_Types].xml` + `word/` / `xl/` / `ppt/` | OOXML (DOCX/XLSX/PPTX; macro-enabled DOCM/XLSM/PPTM/PPSM; XLSB) | 4.6 |
| `META-INF/MANIFEST.MF` + `.class` | JAR | 4.18 |
| `AndroidManifest.xml` + `classes*.dex` (AAB: `base/manifest/`) | APK / AAB | 4.19 |
| `AppxManifest.xml` + `AppxBlockMap.xml` + `AppxSignature.p7x` | MSIX/AppX (including `.msixbundle`/`.appxbundle`) | 4.15 |
| `mimetype` = `application/vnd.oasis.opendocument.*` | ODF (ODT/ODS) | 4.6 |
| `extension.vsixmanifest` | VSIX (VS / VS Code extension) | 4.24 |
| `*.nuspec` | NuGet | 4.24 |
| `*.dist-info/` (`METADATA`, `RECORD`) | Python wheel (WHL) | 4.24 |
| A `Cr24` header in front + `manifest.json` / `manifest.json` (XPI) | Browser extension (CRX / XPI) | 4.24 |
| None of these | Generic archive | 4.12 |

### 3.4 Entropy

- [ ] **The global entropy and the section/block entropy graph were examined.** *Why:* Values above 7.2 usually indicate compression or encryption. A flat high plateau + few imports is a packer sign. A sudden peak in a flat graph shows an embedded encrypted blob. **Tool:** [S] DIE entropy, `binwalk -E`, `ent`, Binary Refinery `entropy`.
- [ ] **Which region has high entropy was noted** (`.text`, `.rsrc`, overlay, resource ID). *Why:* Location information is mandatory in the escalation package (Section 12).

### 3.5 Strings and FLOSS

- [ ] **ASCII and UTF-16LE strings were extracted** (minimum length 4-6). *Why:* A significant part of the strings in Windows binaries is UTF-16LE. **Tool:** [S] `strings -a -n 6`, `strings -el`, Sysinternals `strings`.
- [ ] **Stack, tight and decoded strings were extracted with FLOSS.** *Why:* Reveals strings built at run time. **Tool:** FLOSS (the static part [S], decoded-string emulation [E]). Linux ELF support is limited.
- [ ] **Strings were prioritised.** **Tool:** [S] StringSifter (`rank_strings`).
- [ ] **Suspicious keywords are scanned for:**
  - Execution: `cmd.exe /c`, `powershell -enc`, `-w hidden`, `IEX`, `FromBase64String`, `rundll32`, `regsvr32`, `mshta`, `certutil -decode`, `bitsadmin`
  - Persistence: `schtasks`, `Run` keys
  - Impact (ransomware): `vssadmin delete shadows`, `bcdedit`, `wevtutil cl`
  - Injection/loader APIs: the sets in Appendix 14.2

  *Why:* Indicators of execution, injection, persistence, defense evasion and impact. **Tool:** [S] grep, YARA, PEStudio blacklist.
- [ ] **Network indicators were collected:** URLs, domains, IPs, User-Agents, URI paths, mutexes, named pipes, `.onion`, Telegram/Discord webhooks, wallet addresses. For details see Section 7.
- [ ] **A first attempt was made for base64, hex, XOR, ROT and gzip layers.** **Tool:** [S] CyberChef (Magic), `base64dump.py`, XORSearch, Binary Refinery.
- [ ] **PDB paths, build paths, user names and language/locale hints were noted.** *Why:* Valuable for clustering. Not evidence for attribution on their own (Section 8).

> **Note:** A crypto constant scan (AES S-box, CRC32 table etc.) cannot find **constant-less** algorithms such as RC4, XOR and custom LCGs. Do not conclude "no constants, so no encryption". capa's RC4 rules and FLOSS decoded strings partly close this gap; definitive detection requires RE.

### 3.6 YARA and capa

- [ ] **Internal YARA rules were run.** **Tool:** [S] `yara -r -s -m` or YARA-X `yr scan`.
- [ ] **Community rule sets were run:** YARA-Forge (core/extended), signature-base (Neo23x0), ReversingLabs, Elastic protections-artifacts, Malpedia.
- [ ] **The meta and matching strings of matched rules were examined.** *Why:* Rule quality varies. A family rule and a hunting rule are not given the same weight (Section 11).
- [ ] **capa was run and its JSON output stored** (`capa -j`). *Why:* Gives a fast, explainable answer to "what can it do?"; includes ATT&CK and MBC mapping. Supported formats: PE, ELF, .NET and shellcode (`--format sc32`/`sc64`). **Tool:** [S] capa.
- [ ] **capa anti-analysis rules were noted.** *Why:* An early warning that dynamic analysis may fail.
- [ ] **If the capa output is empty or very weak and the imports are minimal, the possibility of "API hashing / dynamic resolution" was flagged.** *Why:* This situation leads to a wrong "low capability" conclusion. It is an RE trigger (Section 12).
- [ ] **ClamAV and the corporate AV were run for a second opinion** (in an isolated VM, offline). **Tool:** [S] `clamscan`, `MpCmdRun -Scan`.

### 3.7 Code signing and certificates (single authority for all platforms)

The type-specific sections only write the differences and refer here.
- [ ] **PE Authenticode:** Is there a signature, and **is it valid** (hash match, chain, revocation)? Signer, issuer, serial, thumbprint, validity dates and timestamp (countersignature) were checked. *Why:* Stolen or "shell company" certificates are a strong pivot. An invalid signature is a masquerading indicator (T1036.001). **Tool:** [S] `sigcheck -a -h -i`, `osslsigncode verify`, `signify`, PowerShell `Get-AuthenticodeSignature`, VT signature info.
- [ ] **Revocation status was checked.** Is the certificate on known abuse lists? *Why:* Revoked but timestamped signatures may still look "valid". **Tool:** CRL/OCSP, Cert Graveyard, abuse.ch.
- [ ] **Data appended outside the signature was checked.** Is there WIN_CERTIFICATE padding, unauthenticated attributes or an overlay appended after the signature? *Why:* Used to hide a config/payload without breaking the signature (WinVerifyTrust padding, the CVE-2013-3900 class). **Tool:** [S] `pefile` (comparing the security directory size with the end of the file).
- [ ] **Catalog-signed system files were checked.** *Why:* These files carry no signature themselves; the signature is in the catalog. **Tool:** [S] `sigcheck -i`.
- [ ] **The side-loading context was evaluated.** Is there an unsigned DLL next to a signed legitimate host EXE? *Why:* In that case the signed EXE is innocent and the DLL is not (T1574.001). **Tool:** HijackLibs, folder context.
- [ ] **Driver signatures were checked:** WHQL, cross-sign, test-sign, stolen EV. The file is looked up in the **LOLDrivers** list and in the Microsoft vulnerable driver blocklist. *Why:* BYOVD. **Tool:** [S] `sigcheck`, loldrivers.io (hash lookup).
- [ ] **macOS signatures were checked:** ad-hoc / Developer ID, Team ID, CDHash, notarization (stapled ticket), hardened runtime, entitlements. *Why:* An ad-hoc signature combined with Gatekeeper bypass instructions is an indicator of malicious intent. The Team ID is a strong pivot. **Tool:** [S] `codesign -dvvv --entitlements -`, `spctl -a -vv`, `rcodesign` (Linux), `jtool2 --sig`.
- [ ] **Android signatures were checked:** signature scheme v1/v2/v3/v4, certificate SHA256, subject, debug/self-signed certificate, mismatch with the legitimate app's certificate. *Why:* Detecting repackaged/trojanised apps. **Tool:** [S] `apksigner verify --print-certs`, `keytool -printcert -jarfile`.
- [ ] **MSIX/AppX and MSI signatures were checked:** the `AppxSignature.p7x` publisher information, the match between the Manifest Publisher and the certificate subject. *Why:* Abused MSIX campaigns arrive signed; the signatures are mostly EV/OV certificates obtained in the name of newly founded companies. **Tool:** [S] `signtool verify /pa /v`, `osslsigncode`.
- [ ] **Script and macro signatures were checked:** the PS1 Authenticode block, the VBA project signature. **Tool:** [S] `Get-AuthenticodeSignature`, `olevba`.

> **A valid signature ≠ clean.** A signature **lowers** the risk score; it does not zero it. When an abused certificate is detected, a revocation notice is sent to the CA (with OP-9 coordination).

### 3.8 Passive threat intel (lookup order)

| Step | Check | Why | Tool |
|---|---|---|---|
| 1 | **Internal sources first:** Has the hash, domain or IP been seen in the SIEM/EDR? On how many hosts, and when first? | Determines the blast radius. More valuable than external TI. | EDR hash search, SIEM, proxy/DNS logs, internal MISP/OpenCTI |
| 2 | **Exact-hash lookup** (no upload) | If the sample is known, the family, first_seen, sandbox report and config are ready. | VirusTotal, MalwareBazaar, Hybrid Analysis, Triage, ThreatFox, OTX, InQuest Labs, Kaspersky OpenTIP, MetaDefender (hash), MISP |
| 3 | **Certificates and drivers** | Abused certificates, BYOVD. | VT, Cert Graveyard, LOLDrivers |
| 4 | **Network IOCs (passive)** | Infrastructure reputation. | URLhaus, ThreatFox, VT, urlscan (search), AbuseIPDB, pDNS |
| — | *Fuzzy/clustering pivots, AV label normalisation, submission analysis* | L2/CTI work. | Section 8 |

**Interpreting TI results:**

- [ ] **The detection ratio was not taken as a verdict on its own.** Which vendor detected it and under which name was examined. Generic/ML names (`Trojan.Gen`, `Heur`) are weak signals; a consistent family name is strong evidence.
- [ ] **It was accepted that 0 detections does not mean "clean".** New or targeted samples initially get 0 detections.
- [ ] **The first-seen date and prevalence were interpreted.** New + low prevalence + suspicious features means high risk. Old + widespread + clean is probably legitimate.
- [ ] **It was taken into account that sandbox reports were produced in someone else's environment.** For anti-VM samples these reports may be incomplete; they are cross-validated with your own static findings.
- [ ] **Community comments and YARA/Sigma matches were marked as "unverified data".**

### 3.9 L1 exit

- [ ] A quick type-specific tool was run (Appendix 14.1).
- [ ] A first risk score and verdict were determined (Section 11).
- [ ] A decision was made: **close** (with a rationale), **hand over to L2** or **escalate directly** (Section 12).

---
## 4. File Type Matrix (L2)

**Steps common to every type:** these are not repeated below. Hashes (3.1), strings/FLOSS (3.5), entropy (3.4), YARA/capa (3.6), signature (3.7), metadata, embedded/overlay scanning, and feeding every extracted child into the 2.2 loop.

**Item structure:** **What is checked** · *Why it matters* · Tool [S/E/D] · `ATT&CK`. At the end of each type there is an **RE deep-dive note**; it shows where to look at L3.

### 4.0 Decision tree (routing by real type)

```
Real type (3.3)
├─ MZ ──────────────► 4.1 PE
│   ├─ CLR header ──► 4.2 .NET
│   ├─ Installer/SFX (NSIS, Inno, InstallShield, WiX, 7z/RAR SFX) ► 4.13
│   ├─ Packer/protector ► 4.1 + 6.1 (static unpack attempt)
│   ├─ Go/Rust/Nim/Delphi/VB6/AutoIt/PyInstaller/Electron ► Section 5
│   └─ Subsystem NATIVE / .sys ► 4.1 (driver rows)
├─ ELF ─────────────► 4.3
├─ Mach-O / fat / DMG / XAR(pkg) / .app ► 4.4
├─ OLE2 ──┬─ Word/Excel/PPT 97-2003 ► 4.6
│         ├─ MSI ► 4.14
│         └─ MSG ► 4.23
├─ ZIP ───┬─ OOXML/ODF ► 4.6 │ JAR ► 4.18 │ APK ► 4.19 │ MSIX ► 4.15
│         ├─ VSIX/NuGet/WHL/CRX/XPI ► 4.24
│         └─ generic ► 4.12
├─ PDF ► 4.8 │ RTF ► 4.7 │ OneNote ► 4.9 │ LNK ► 4.10 │ CHM ► 4.20
├─ ISO / IMG / VHD(X) ► 4.11 │ RAR/7z/CAB/TAR/GZ/XZ ► 4.12
├─ XML ───┬─ MSC ► 4.16 │ .library-ms / .searchConnector-ms ► 4.17
│         ├─ SVG ► 4.22 │ .appinstaller ► 4.15
├─ INI-like (.url / .scf) ► 4.17
├─ HTML / HTA / XHTML ► 4.21
├─ EML (MIME) ► 4.23
├─ Text/script (shebang, BOM, readable) ► 4.5
├─ Image / media / font ► 4.25
├─ Firmware / UEFI ► 4.26
└─ Unrecognised blob / shellcode ► 4.27
```

---

### 4.1 PE (EXE / DLL / SYS / SCR / CPL / OCX / XLL / EFI)

- [ ] **Machine, Characteristics and Subsystem** (x86/x64/ARM64/ARM64EC; is it a DLL; GUI/CUI/Native/EFI). *Why:* Gives the target platform and how it runs. `.scr`/`.cpl` are really EXE/DLL; `.xll` is an Excel add-in DLL. [S] PEStudio, PE-bear, `pefile`, LIEF, `rabin2 -I`. `—`
- [ ] **Section names, permissions and sizes:** `UPX0/1`, `.themida`, `.vmp0/1`, `.enigma1`, `.aspack`, `.MPRESS1`, `.ndata` (NSIS), random or empty names; an **RWX** section; `VirtualSize` ≫ `SizeOfRawData` (raw = 0); per-section entropy. *Why:* The strongest indicators of packers, crypters and self-modifying code. Modified UPX (with renamed sections) is a common evasion method. [S] DIE, PE-bear, `pefile`, `upx -t`. `T1027.002`
- [ ] **Entry point location:** Is the EP in the last section, outside `.text`, in a writable section, close to the overlay? *Why:* An indicator of packers and infectors. **EP = 0:** suspicious in a DLL with code/exports; normal in a resource-only DLL (MUI/language DLLs). [S] PE-bear, DIE. `T1027.002`
- [ ] **Import table:** the number of imports (if only `LoadLibrary`/`GetProcAddress`/`VirtualAlloc`, dynamic resolution or a packer), ordinal-only imports, **delay-load imports** (some tools do not show them), suspicious API sets (Appendix 14.2). *Why:* Gives an initial capability estimate and is the basis of the imphash. [S] PEStudio (blacklist), PE-bear, CFF Explorer, capa, MalAPI.io. `T1106`, `T1027.007`
- [ ] **Export table:** the match between the DLL internal name and the file name; exports such as `DllRegisterServer`, `ServiceMain`, `DllGetClassObject`, `ReflectiveLoader` and a single odd export; forwarders; imitating the export list of a legitimate DLL (side-loading proxy). *Why:* Shows the loading mechanism (rundll32/regsvr32/service/side-loading); the export name is carried into Sigma. [S] `pefile`, PE-bear, `dumpbin /exports`, HijackLibs. `T1574.001`, `T1218.011`, `T1218.010`
- [ ] **TLS directory:** the `AddressOfCallBacks` array is listed and every callback is marked as "code before the EP". *Why:* Anti-debug and unpacking code can hide here. Presence is not enough; the content is read at L3. [S] PE-bear, PEStudio. `T1622`
- [ ] **Resources:** type/name/language ID, size and entropy; an embedded `MZ`/ZIP/encrypted blob in `RT_RCDATA` or custom types; the icon (an EXE with a Word/PDF icon, a stolen legitimate app icon); VERSIONINFO (inconsistency between OriginalFilename, CompanyName and the real name and signature; an unsigned "Microsoft Corporation"). *Why:* Detecting dropper payloads and masquerading. [S] Resource Hacker, `pefile`, `wrestool`, PEStudio. `T1027.009`, `T1036.005`
- [ ] **Manifest:** `requestedExecutionLevel` (`requireAdministrator`/`highestAvailable`), `autoElevate`, `uiAccess`, `dependentAssembly` (side-by-side hijack). *Why:* Shows intent to escalate privileges and UAC behaviour. [S] Resource Hacker, `sigcheck -m`. `T1548.002`
- [ ] **Overlay:** size, entropy, starting magic (NSIS/Inno/SFX/PyInstaller cookie/AutoIt/encrypted config). The Authenticode certificate table is evaluated separately from the overlay. *Why:* Installer data, a hidden config or an additional payload can be here. [S] PEStudio, DIE, `pefile.get_overlay()`. `T1027.009`
- [ ] **Rich header:** is it present, is it consistent (see the RE note)? A Rich header in a MinGW/Go/Delphi binary, or its absence in an MSVC binary, is an anomaly. *Why:* A toolchain fingerprint. A fake Rich header is a known false-flag method (Olympic Destroyer). [S] `pefile`, `richprint`. `—` (CTI artefact)
- [ ] **Debug directory:** CodeView `RSDS` (GUID, age, **PDB path**), POGO, `VC_FEATURE`, `REPRO`. *Why:* The PDB path is a high-value clustering pivot carrying user name, project name and language hints. It can be deleted or faked. [S] PEStudio, `pefile`. `—`
- [ ] **Timestamp consistency:** FileHeader `TimeDateStamp`, export/debug/resource directory timestamps, signing time, VT first_seen. Special cases: 0 or a future date; Delphi's fixed `0x2A425E19` (1992) value; in a REPRO build the timestamp is a hash. *Why:* Detecting manipulation and building a campaign timeline. [S] `pefile`, PEStudio. **No ATT&CK mapping; it is a CTI artefact.** T1070.006 is for file system (MACB) times; it does not map to the PE header timestamp.
- [ ] **CheckSum:** Mandatory for drivers; a mismatch shows it was patched afterwards. `CheckSum = 0` is normal for a user-mode PE; the signal is meaningful only for drivers or for a populated but wrong checksum. [S] `pefile` (`verify_checksum`, `generate_checksum()`). `—`
- [ ] **DllCharacteristics:** ASLR, DEP/NX, CFG, HIGH_ENTROPY_VA, FORCE_INTEGRITY. *Why:* Missing flags point to an old or special toolchain, or to a hand-built PE. [S] PE-bear, `pefile`. `—`
- [ ] **Anti-analysis strings and APIs:** `IsDebuggerPresent`, `CheckRemoteDebuggerPresent`, `NtQueryInformationProcess`, VM artefact strings (`VBOX`, `vmtoolsd`, `SbieDll`), `GetTickCount` deltas, locale/keyboard checks (excluding CIS countries). *Why:* A sandbox evasion indicator. The locale check is a weak attribution signal and easy to imitate. [S] capa, FLOSS. `T1497.001`, `T1622`, `T1614.001`, `T1480`
- [ ] **Shellcode loader patterns:** `VirtualAlloc`/`VirtualProtect` + copying + execution via a callback (`EnumSystemLocalesA`, `CreateThreadpoolWait`, `EnumChildWindows`, `CertEnumSystemStore`); syscall stubs (`0F 05`); `ntdll` unhooking; AMSI/ETW patch strings. *Why:* Shows modern loader and EDR evasion capability (Cobalt Strike, Sliver, Havoc and Brute Ratel stagers). [S] capa, YARA. `T1620`, `T1055`, `T1562.001`, `T1106`
- [ ] **Driver (.sys) specific checks:** `Subsystem = Native`; imports (`ntoskrnl.exe`, `FltMgr.sys`, `MmMapIoSpace`, `ZwTerminateProcess`, `ObRegisterCallbacks`, `PsSetCreateProcessNotifyRoutine`, `IoCreateDevice`); `\Device\` and `\DosDevices\` strings; a LOLDrivers match (3.7). *Why:* Detecting BYOVD/EDR killers and rootkits. The device name is also an IOC. [S] PEStudio, capa, loldrivers.io. `T1068`, `T1562.001`, `T1014`
- [ ] **Language/compiler detection** was done and the appropriate toolchain chosen (Section 5). [S] DIE.

**RE deep-dive note (PE):**
- **DOS header:** Is `e_lfanew` reasonable, is the DOS stub standard, is data hidden in the stub?
- **Header consistency:** `SizeOfImage`/`SizeOfHeaders` alignment is checked. Whether a malformed header is interpreted differently by different parsers (comparing pefile, PE-bear, LIEF) is examined.
- **x64 `.pdata`:** Gives function boundaries. Its absence in a non-packed binary is an anomaly.
- **Load Config:** CFG tables, SafeSEH, security cookie.
- **Relocations:** a missing `.reloc` in a DLL.
- **Rich header validation:** the XOR key is recomputed over the DOS header + stub. The `@comp.id` list is compared with the linker version and the compiler's release date.
- **TLS callback** contents are read in the disassembler (Section 6.2).

---

### 4.2 .NET Assembly

- [ ] **CLR header and flags** (`ILONLY`, `32BITREQUIRED`, `STRONGNAMESIGNED`); runtime version; mixed mode (C++/CLI). *Why:* .NET needs a completely different toolchain. [S] DIE, `dnfile`, CFF Explorer.
- [ ] **Build form** — which of three cases?
  - **ReadyToRun (R2R):** Contains full IL. ILSpy and dnSpyEx open it normally; native code is present in addition.
  - **Single-file bundle:** There is a bundle manifest in the overlay. Extracted with [S] `sfextract` or ILSpy's bundle support.
  - **NativeAOT:** No IL and no CLR header. Native RE is required; a matter for escalation.

  [S] DIE. `T1027`
- [ ] **Obfuscator detection:** ConfuserEx (`ConfusedByAttribute`), .NET Reactor, SmartAssembly, Eazfuscator, Babel, Agile.NET, Dotfuscator, custom. *Why:* Determines the choice of deobfuscation tool. The obfuscator + settings combination is a clustering signal. [S] DIE, `de4dot -d` (detection only). `T1027.002`
- [ ] **Reflective loading and stage traces via decompilation:** `Assembly.Load(byte[])`, `AppDomain`, `Reflection.Emit`, `Invoke`, `ResourceManager.GetObject`, `<Module>.cctor`. *Why:* An indicator of fileless and multi-stage loading. [S] dnSpyEx, ILSpy, dotPeek. `T1620`
- [ ] **Embedded/manifest resources:** an encrypted blob, a PE, a payload inside an image (extraction from bitmap pixels). *Why:* The classic method of AgentTesla, Formbook and RAT loaders. [S] dnSpyEx, `dnfile`, `monodis --manifest`. `T1027.003`, `T1027.009`
- [ ] **Config class:** a hardcoded SMTP/FTP/Telegram/Discord webhook, C2, mutex, AES key + base64 settings. Known namespaces: AsyncRAT, Quasar, DcRAT, XWorm, VenomRAT, AgentTesla, RedLine. *Why:* The richest source of IOCs, and it gives fast family detection. [S] dnSpyEx, config extractors (6.8). `T1219`, `T1555`, `T1056.001`
- [ ] **Assembly metadata:** MVID, TypeLib GUID, AssemblyTitle/Company, target framework. *Why:* Enables clustering. In open-source RATs the TypeLib GUID **shows the family, not the actor** (Section 8). [S] `dnfile`, VT `dot_net_guids`. `—`
- [ ] **P/Invoke (`DllImport`) signatures:** Show native API use (injection etc.). [S] dnSpyEx, capa. `T1106`

**RE deep-dive note (.NET):**
- `<Module>.cctor` is examined first; decryptors are usually put here.
- The `#US` stream contains user strings.
- For string encryption, proxy delegates, anti-tamper and resource encryption see the .NET row in 6.4 (de4dot `--strtyp delegate --strtok <token>`, NETReactorSlayer, EazFixer, OldRod).

---

### 4.3 ELF (Linux / IoT / Container / Android native)

- [ ] **`e_ident`, `e_machine` and `e_type`:** class 32/64; endianness; OSABI; architecture (x86_64, AArch64, ARM, MIPS/MIPSEL, PPC, SPARC, RISC-V); type (EXEC, DYN/PIE, REL = `.ko`/object). *Why:* IoT botnets come in many architectures. Without the right architecture and endianness, disassembly is meaningless. [S] `readelf -h`, `file`, LIEF, `rabin2 -I`. `—`
- [ ] **Program headers:** `PT_INTERP` (an abnormal path points to a custom loader), `PT_LOAD` permissions (RWX), `PT_GNU_STACK` (executable stack), `PT_DYNAMIC`, `PT_TLS`. *Why:* Loading is done by segments. Sections can be deleted, segments cannot. [S] `readelf -l`, LIEF. `—`
- [ ] **Section headers:** absence (`e_shnum = 0`, `sstrip`), a corrupt `e_shoff`, section/segment mismatch. *Why:* This anti-analysis manipulation breaks tools. [S] `readelf -S`, `pyelftools`, LIEF (parsers are compared). `T1027`
- [ ] **Symbols and dependencies:** is it stripped; static/dynamic linking; `DT_NEEDED`; `RPATH`/`RUNPATH` (hijack). **Never run `ldd` on an unknown binary.** In some cases `ldd` can load and run the binary; use `readelf -d` or `objdump -p` instead. [S] `readelf -d --dyn-syms`, `nm -D`. `T1574.006`
- [ ] **Constructors:** `.init`, `.init_array`, `.preinit_array`, `.ctors`, `DT_INIT`. *Why:* Code that runs before `main` (the TLS callback equivalent). [S] `readelf -d`. `—`
- [ ] **Userland rootkit hints:** a `.so` exporting libc functions such as `readdir`, `open`, `fopen`, `accept`, `pam_*`; `dlsym(RTLD_NEXT, ...)`; the `/etc/ld.so.preload` string. *Why:* LD_PRELOAD-based hiding. [S] `nm -D`, capa. `T1574.006`, `T1014`
- [ ] **Packer:** the `UPX!` magic (often erased or corrupted), `l_info`/`p_info` structures, a single RWX `PT_LOAD` + high entropy. *Why:* Very common in IoT malware. A standard `upx -d` does not work; the magic must be repaired first (6.1). [S] DIE, `upx -t`, YARA. `T1027.002`
- [ ] **Compiler and language traces:** `.note.gnu.build-id`, `.comment` (GCC/Clang version, distro), `.go.buildinfo`, `/rustc/`. *Why:* Toolchain detection and clustering (Go/Rust families such as Sliver, Kaiji, P2Pinfect). [S] `readelf -n`, `readelf -p .comment`, GoReSym. `—`
- [ ] **Persistence and purpose strings:** `/etc/cron*`, systemd units, `/etc/rc.local`, `~/.bashrc`, `authorized_keys`, `/bin/busybox`, `/proc/net/tcp`, `iptables`, `stratum+tcp://`, `xmrig`, wallet addresses, Mirai attack IDs / telnet credential lists, ESXi (`esxcli`, `vim-cmd`, `.vmdk`). *Why:* Indicators of botnets, miners, rootkits and ESXi ransomware. [S] strings, FLOSS, YARA, capa. `T1053.003`, `T1543.002`, `T1098.004`, `T1496`, `T1498`, `T1110`
- [ ] **Kernel modules (`.ko`) and eBPF:** `.modinfo` (license, vermagic, author); `init_module`/`cleanup_module`; `sys_call_table` references; **kprobe/ftrace use**. `kallsyms_lookup_name` is not exported in kernels after 5.7; modern rootkits get the address via `register_kprobe`. So the string list is extended to `register_kprobe` + `kallsyms_lookup_name` + `ftrace_set_filter_ip`. In eBPF objects the program types (kprobe, tracepoint, XDP) are examined. *Why:* Detecting kernel rootkits and eBPF implants. [S] `modinfo <file>` (metadata only), `readelf`, `llvm-objdump -d` (BPF), `bpftool` (for the extracted object). `T1014`, `T1547.006`
- [ ] **Android native `.so`:** `JNI_OnLoad`, `Java_<package>_<class>_<method>` exports, the `RegisterNatives` table. *Why:* Maps the Java ↔ native bridge. [S] Ghidra/IDA + jadx. `—`

**RE deep-dive note (ELF):**
- In a statically linked, stripped binary, library separation is done with libc signatures (6.3).
- A binary without sections is loaded from its segments.
- `.init_array` entries are marked as code before the EP.

---

### 4.4 Mach-O and macOS packages (.app / .dmg / .pkg)

- [ ] **Universal (fat) binary:** Which slices are present (x86_64, arm64, arm64e)? Each slice is analysed separately. *Why:* Slices can contain different code; one may be harmless and the other malicious. [S] `lipo -info`/`-detailed_info`, `ipsw macho info`, LIEF. `—`
- [ ] **Header:** `cputype`, `filetype` (MH_EXECUTE, MH_DYLIB, MH_BUNDLE, MH_KEXT_BUNDLE), flags (PIE, `MH_ALLOW_STACK_EXECUTION`). [S] `otool -hv`, MachOView, `rabin2 -I`. `—`
- [ ] **Load commands:**
  - `LC_LOAD_DYLIB` / `LC_LOAD_WEAK_DYLIB` / `LC_REEXPORT_DYLIB` / `LC_RPATH`: dylib hijacking/proxying
  - `LC_MAIN`: entry point
  - `LC_SEGMENT_64` maxprot/initprot (RWX)
  - `LC_BUILD_VERSION`
  - `LC_FUNCTION_STARTS`: function boundaries in a stripped binary
  - `LC_ENCRYPTION_INFO(_64)`: if `cryptid = 1`, the code is encrypted (iOS FairPlay)

  [S] `otool -l`, `jtool2 -l`, `ipsw macho info`. `T1574.004`
- [ ] **Code signature and entitlements:** Details are in 3.7. Dangerous entitlements: `com.apple.security.cs.disable-library-validation`, `allow-unsigned-executable-memory`, `get-task-allow`. `T1553.002`, `T1553.001`
- [ ] **Constructors:** `__mod_init_func`, `__init_offsets`, ObjC `+load`. *Why:* Code that runs before `main`. [S] `otool -s __DATA __mod_init_func`. `—`
- [ ] **ObjC/Swift metadata:** `__objc_classlist`, `__objc_methname`, `__swift5_types`. *Why:* Meaningful names remain even in a stripped binary. [S] `class-dump`, `ipsw class-dump`, `dsdump`, `swift-demangle`. `T1027`
- [ ] **`.app` bundle:** `Info.plist` (`CFBundleIdentifier`, `LSUIElement` = hidden app), scripts/binaries under `Resources/`, LaunchAgent/Daemon plist templates, Login Items. *Why:* Persistence and hiding. [S] `plutil -p`. `T1543.001`, `T1543.004`, `T1547.015`
- [ ] **`.pkg` (XAR):** `preinstall`/`postinstall` scripts, JavaScript in the `Distribution` XML. *Why:* Code that runs with root privileges during installation. [S] `pkgutil --expand-full` (macOS), `xar -xf` + `cpio` (Linux), Suspicious Package. `T1546.016`
- [ ] **`.dmg`:**
  - The content is extracted. On Linux `7z x` opens most DMGs; for APFS/ULFO DMGs use the `apfs-fuse`/`dmg` tools, and on macOS `hdiutil attach -nobrowse -readonly` in an isolated environment. `dmg2img` may fall short on newer formats.
  - Hidden files and the instructions in the `.background` image ("right-click → Open", "drag to Terminal") are examined: this is Gatekeeper-bypass social engineering.

  [S]. `T1204.002`, `T1553.001`
- [ ] **Stealer patterns:** `osascript -e`, `display dialog ... hidden answer`, `security find-generic-password`, Keychain, browser profiles (`Login Data`), crypto wallet extension IDs, Telegram/Notes access, `xattr -c`, `curl -o /tmp/`. *Why:* Families such as AMOS/Atomic, Banshee, Cuckoo, Poseidon. [S] strings, FLOSS. `T1555.001`, `T1056.002`, `T1059.002`
- [ ] **AppleScript (`.scpt`, magic `FasdUAS`):** Scripts containing source are opened with [S] `osadecompile`. **Run-only** compiled scripts cannot be opened with `osadecompile`; for these the [S] `applescript-disassembler` + `aevt_decompile` (SentinelOne) chain is used. Most modern macOS stealers arrive run-only. `T1059.002`
- [ ] **For Python/Electron/Go/Rust-based Mach-O** see Section 5.

**RE deep-dive note (Mach-O):**
- Function boundaries are recovered with `LC_FUNCTION_STARTS`.
- Xrefs are derived from ObjC selrefs.
- `__mod_init_func` entries are marked as code before the EP.

---

### 4.5 Scripts (PS1, VBS/VBE, JS/JSE, HTA, BAT/CMD, WSF/WSC/SCT, Python, Shell, PHP/Perl, AppleScript)

**Principle:** Scripts are readable text but usually contain multi-layer obfuscation. Deobfuscation is first attempted with **[S]** methods: CyberChef, AST parsing, peeling layers with regexes. The technique of replacing the `eval`/`IEX`/`Execute` call with `print`/`Write-Output` and running only the decode step is in the **[E]** category; it is applied in an isolated VM with the network off. No line that makes a network connection or writes a file is ever run. Each layer is saved to a separate file (`layer1.ps1`, `layer2.ps1` …) and hashed; each layer is a separate detection opportunity.

**Common checks:**

- [ ] **The real language was determined.** The extension can be misleading: JS inside a `.txt`, WSH JScript mistaken for Node. [S] manual inspection, `file`, DIE.
- [ ] **The encoding was checked:** UTF-16LE, BOM, homoglyphs, zero-width characters. In BAT files the UTF-16 BOM trick makes the file look garbled in an editor. [S] `xxd`, `cat -A`, `file -i`, `uchardet`, CyberChef. `T1027`
- [ ] **Obfuscation indicators and the number of layers were determined:** string concat/reverse/replace, `char()`/`ChrW()`/`[char]` arrays, the format operator (`-f`), ticks (`` ` ``), case randomisation, `-join`, an extremely long single line. *Why:* The layering technique is the obfuscator's identity (Invoke-Obfuscation, Chimera, javascript-obfuscator). `T1027.010`, `T1140`
- [ ] **Embedded base64/hex/gzip/deflate blobs** were decoded and fed into the 2.2 loop as children. [S] CyberChef, `base64dump.py`, Binary Refinery. `T1027.009`
- [ ] **Download cradles were scanned for:** `Net.WebClient`, `Invoke-WebRequest`, `DownloadString`, `Start-BitsTransfer`, `MSXML2.XMLHTTP`, `WinHttp.WinHttpRequest`, `curl`, `wget`, `certutil -urlcache`. *Why:* They yield network IOCs and turn into Sigma rules. `T1105`, `T1059`
- [ ] **LOLBin use was scanned for:** `mshta`, `rundll32`, `regsvr32 /i:http` (Squiblydoo), `msiexec /i http`, `cmstp`, `odbcconf`, `installutil`, `msbuild`, `forfiles`, `pcalua`, `conhost --headless`, `wmic`. [S] grep, the LOLBAS reference. `T1218.*`, `T1127.001`
- [ ] **Persistence mechanisms were scanned for:** `schtasks`/`Register-ScheduledTask`, Run keys, the Startup folder, WMI subscriptions, services. `T1053.005`, `T1547.001`, `T1546.003`
- [ ] **Environment and sandbox checks were scanned for:** domain-join checks, user/hostname blacklists, RAM/CPU count, uptime, language, geolocation APIs, `sleep`. *Why:* An indicator of execution guardrails. A condition to run only in a specific domain points to a targeted campaign. `T1480`, `T1497`
- [ ] **Traces of LLM generation were noted** (overly explanatory comments, emoji, verbose variable names). These traces are **not an attribution signal**, only a descriptive note.

**Language-specific checks:**

| Language | Check | Tool | ATT&CK |
|---|---|---|---|
| **PowerShell** | `-EncodedCommand`/`-enc` (UTF-16LE base64), `IEX`, `[Reflection.Assembly]::Load`, `Add-Type` (inline C#), AMSI/ETW bypass strings (`AmsiUtils`, `amsiInitFailed`, `AmsiScanBuffer`, `EtwEventWrite`), `-ExecutionPolicy Bypass`, `-WindowStyle Hidden`, `Set-MpPreference`, gzip/Deflate streams | [S] PowerShell AST parsing (`[System.Management.Automation.Language.Parser]::ParseInput`, without running), CyberChef, Revoke-Obfuscation (detection); [E] PowerDecode, PSDecode. (PSScriptAnalyzer is a lint tool, not a deobfuscation tool.) | `T1059.001`, `T1562.001`, `T1620` |
| **VBScript / VBE** | `.vbe` decoding; `CreateObject("WScript.Shell")`, `MSXML2.XMLHTTP`, `ADODB.Stream`, `Execute`/`ExecuteGlobal`/`Eval`, `Chr()` chains, `GetObject("winmgmts:")` | [S] `decode-vbe.py` (Didier Stevens; decodes VBE and JSE), CyberChef; [E] ViperMonkey (unmaintained) | `T1059.005` |
| **JScript / JS / JSE** | `.jse` decoding; `ActiveXObject`, `WScript.Shell`, `eval`, the `Function()` constructor, `String.fromCharCode`, javascript-obfuscator signatures (`_0x` variables, string array rotation) | [S] `decode-vbe.py`, `js-beautify`, `webcrack`, `synchrony`, `de4js`; [E] `box-js` (really executes the script) | `T1059.007` |
| **HTA** | `<HTA:APPLICATION>` attributes (`windowState=minimize`, `showInTaskbar=no`), embedded VBS/JS, polyglots (a PE inside an HTA or an HTA inside a PNG/PDF) | [S] text editor, `binwalk` | `T1218.005` |
| **BAT / CMD** | `%var:~x,y%` substring obfuscation, `^` escapes, `cmd /v` delayed expansion, `certutil -decode`, extracting a payload from itself (`findstr`/`more +N`) | [S] `batch_deobfuscator`, CyberChef | `T1059.003`, `T1027.010` |
| **WSF / WSC / SCT** | Several `<job>`/`<script language=>` blocks, a scriptlet + `regsvr32 /i`, a remote `src=` | [S] XML parser | `T1059.005`, `T1059.007`, `T1218.010` |
| **Python (.py/.pyc/.pyw)** | `exec`/`eval`/`compile`, `marshal.loads`, `zlib.decompress(base64…)`, `ctypes` + `VirtualAlloc` (shellcode loader), PyArmor (`pyarmor_runtime`, `__pyarmor__`), install-time code in the `setup.py` of a typosquat package; `.pyc` magic → Python version | [S] parsing with the `ast` module, decompiler choice per the Python table in Section 5, GuardDog | `T1059.006`, `T1195.002` |
| **Shell (sh/bash/zsh)** | `curl\|sh`, `wget -O- \| bash`, `base64 -d \| sh`, `/dev/tcp/`, `nohup`, `chattr +i`, writing crontab/systemd/rc.local, adding `authorized_keys`, miner patterns, `history -c`, killing competing miners | [S] text editor, `shellcheck` (parse), CyberChef | `T1059.004`, `T1070.003`, `T1053.003` |
| **PHP / Perl / Ruby (webshell)** | `eval(base64_decode(...))`, `gzinflate`, `str_rot13`, `assert`, `preg_replace /e`, taking the command via `$_POST`/`$_REQUEST` | [S] PHP-Malware-Finder, YARA webshell rules, `unphp` | `T1505.003` |
| **AppleScript** | `do shell script`, run-only compilation (see 4.4) | [S] `osadecompile`, `applescript-disassembler` + `aevt_decompile` | `T1059.002` |

**RE deep-dive note (scripts):** For obfuscator-specific string array decoder functions see the "Script obfuscation" row in 6.4.

---

### 4.6 Microsoft Office (OLE2 and OOXML; including ODF)

**A. Format and quick risk indicators**

- [ ] **The format was determined:** OLE2 (`.doc/.xls/.ppt`), OOXML (`.docx/.xlsx/.pptx`; macro-enabled `m` variants; `.ppsx/.ppsm` open directly as a slide show), XLSB (BIFF12), Flat OPC XML, MHT/MHTML, "RTF-as-DOC". [S] `oleid`, `file`, DIE. `—`
- [ ] **Quick indicators were extracted with `oleid`:** VBA, XLM, external relationships, encryption, OLE/Flash objects. *Why:* This is the first minute of triage. [S] `oleid`.
- [ ] **The OLE stream list was examined** (odd or large streams; `VBA/`, `PROJECT`, `_VBA_PROJECT`, `dir`, `ObjectPool`, `Ole10Native`). **The OOXML ZIP content was listed** (`vbaProject.bin`, `activeX/`, `embeddings/`, `externalLinks/`, `customXml/`, `xl/macrosheets/`, `customUI`). [S] `oledir`, `olebrowse`, `oledump.py`, `zipdump.py`, `7z l`.
- [ ] **Encrypted documents were checked** (the `EncryptedPackage` stream). The password is usually in the e-mail body and is itself a campaign artefact. **The "VelvetSweatshop" default password is specific to Excel (XLS/XLSX):** the file is encrypted but Excel opens it without asking the user for a password. It does not apply to Word and PowerPoint. [S] `msoffcrypto-tool -p`, `msoffcrypto-crack`. `T1027.013`

**B. VBA macros**

- [ ] **Auto-exec triggers were searched for:** `AutoOpen`, `Document_Open`, `Workbook_Open`, `Auto_Open`, `Document_Close`/`Auto_Close`, ActiveX events (`_Layout`, `_Painted`). [S] `olevba -a`, `oledump.py -s <n> -v`, `mraptor`. `T1204.002`, `T1059.005`, `T1137.001`
- [ ] **Suspicious keywords were searched for:** `Shell`, `WScript.Shell`, `CreateObject`, `URLDownloadToFile`, `Environ`, `CallByName`, `Declare ... Lib "kernel32"`. The `VirtualAlloc` + `RtlMoveMemory` + `CreateThread` combination is a shellcode runner indicator. [S] `olevba` (Suspicious/IOC table). `T1106`
- [ ] **Payloads hidden outside the macro were searched for:** string splitting, `Chr()`, `StrReverse`; form/control `.Caption`/`.Tag`/`.Text`, document variables, custom properties, cell contents. [S] `olevba --deobf --decode`, `oledump.py` plugins; [E] ViperMonkey. `T1027`
- [ ] **VBA stomping was checked.** Do the P-code and the source code match? If the source is empty or looks harmless while the P-code is populated, there is stomping; EvilClippy traces and the Office version field of `_VBA_PROJECT` are also places to look. *Why:* Evades tools that look at the source. [S] `olevba` (stomping warning), `pcodedmp`, `pcode2code`. `T1027`
- [ ] **A VBA project password or lock was checked.** *Why:* Used to block analysis; `olevba` extracts the code from a locked project too. [S]

**C. Excel 4.0 (XLM) macros**

- [ ] **Macro sheets were searched for** (hidden or "very hidden"), an `Auto_Open` defined name, `EXEC`, `CALL`, `REGISTER`, `FORMULA`, `GET.WORKSPACE` (anti-sandbox), `CHAR()` chains. XLM inside XLSB (BIFF12) is also in scope. [S] `olevba`, `oledump.py -p plugin_biff --pluginoptions "-x"`, `zipdump.py`; [E] XLMMacroDeobfuscator. `T1059`, `T1564`

**D. Macro-less techniques**

- [ ] **Remote template injection:** `attachedTemplate` + `Target="http..."` or UNC + `TargetMode="External"` in `word/_rels/settings.xml.rels`. *Why:* The document has no macro; a macro-enabled template is pulled remotely. [S] `zipdump.py`, `unzip -p`, grep. `T1221`
- [ ] **External relationships:** `oleObject`, `frame`, `hyperlink` and `image` targets. An SMB/WebDAV `\\host\share` target leads to an NTLM hash leak. [S] `grep -r TargetMode`, `oleobj`. `T1187`, `T1221`
- [ ] **MSHTML and protocol handler schemes:** `mhtml:`, `ms-msdt:` (Follina, CVE-2022-30190), `search-ms:`, `ms-officecmd:`, `!x-usc:`. CVE-2021-40444 is also in the MSHTML class. [S] grep, `oleobj`. `T1203`, `T1218`
- [ ] **DDE/DDEAUTO fields:** `w:instrText`, `w:fldSimple`; in Excel `=cmd|' /c ...'!A1`. [S] `msodde`. `T1559.002`
- [ ] **OLE embedded objects:** EXE/JS/LNK/HTA inside `Package`/`Ole10Native`; `Equation.3` (the CVE-2017-11882 family is still exploited). [S] `oleobj -e`, `oledump.py`. `T1027.009`, `T1203`
- [ ] **ActiveX controls** (`activeX/*.bin`, CLSIDs). [S] `oledump.py`, `olevba`.
- [ ] **PowerPoint mouse-over actions** (`ppaction://`). [S] grep. `T1204.002`
- [ ] **Office add-ins:** an `.xll` is actually a PE DLL and is routed to 4.1. `.wll`, `.xlam`, `.ppam` files are also in this scope. [S] DIE. `T1137.006`
- [ ] **Lure and metadata:** `docProps/core.xml` (creator, lastModifiedBy), `app.xml` (Application, Company, Template), **RSIDs**, a fake "Enable Content" image, the language and sector theme. *Why:* RSIDs and the template name can link documents produced in the same actor environment. The lure content shows the targeting. Images are examined without rendering. [S] `exiftool`, `olemeta`, XML inspection, `zipdump.py`. `T1566.001`

**RE deep-dive note (Office):**
- If the P-code does not match the source and `pcode2code` cannot resolve it, escalate to RE.
- Shellcode coming out of an Equation Editor object is routed to 4.27.

---
### 4.7 RTF

- [ ] **Header tolerance and structure:** A header starting with `{\rt` is enough. A corrupt structure, excessively nested groups and control word noise are checked. *Why:* Filters are evaded through parser differences. Hex normalisation is needed in YARA rules. [S] `rtfdump.py`, `rtfobj`. `T1027`
- [ ] **Embedded OLE objects** (`\object`, `\objdata`, `\objupdate`, `\objclass`): `Equation.3`, `Package`, `OLE2Link`, `Word.Document.8`. *Why:* CVE-2017-11882 and CVE-2018-0802 (Equation Editor), CVE-2017-0199 (OLE2Link/URL Moniker) and the CVE-2023-21716 family are exploited this way. [S] `rtfobj` (gives CLSID and CVE hints), `rtfdump.py -f O`. `T1203`, `T1027.009`
- [ ] **Obfuscated hex:** whitespace or control words inserted into the hex data, use of `\bin`. [S] `rtfobj` (normalises), `rtfdump.py`. `T1027`
- [ ] **Shellcode, PEs and URLs coming out of objects** are processed as children; for shellcode move on to 4.27. [S] `rtfobj -s all`, `xorsearch`; [E] `scdbg`.
- [ ] **`\*\template` and remote template references.** [S] `rtfdump.py`, grep. `T1221`
- [ ] **Weaponizer artefacts** ("Royal Road"/8.t etc.). *Why:* These builders are shared; many China-linked groups use the same tool. **Insufficient for attribution on their own.** [S] Community YARA rules. `T1203`, `T1588.005`

**RE deep-dive note (RTF):** Equation Editor shellcode is loaded raw. For GetPC and PEB access see 4.27.

---

### 4.8 PDF

- [ ] **Header position and version, multiple `%%EOF`, junk data before the header.** *Why:* Content can be added afterwards via an incremental update; parser differences are used for evasion. [S] `pdfid.py`, `pdf-parser.py`, `qpdf --check`. `T1027`
- [ ] **Risky keywords:** `/JS`, `/JavaScript`, `/OpenAction`, `/AA`, `/Launch`, `/EmbeddedFile`, `/URI`, `/SubmitForm`, `/GoToR`/`/GoToE`, `/RichMedia`, `/XFA`, `/AcroForm`, `/JBIG2Decode`, `/ObjStm`, `/Encrypt`. Name obfuscation with hex escapes is also checked (`/J#61vaScript`). [S] `pdfid.py` (counts after normalising), `peepdf-3` (the Python 3 fork; the original `peepdf` is Python 2-based and unmaintained). `T1204.002`, `T1059.007`
- [ ] **Stream filters** (a `FlateDecode` + `ASCIIHexDecode` + … chain) and the decoded content. [S] `pdf-parser.py -f -o <n> -d`, `qpdf --qdf --object-streams=disable`, `mutool clean -d`, `mutool show`. `T1027`
- [ ] **JavaScript extraction:** `eval`, `unescape`, heap spray patterns, `util.printf`, `getAnnots`, `this.exportDataObject`. [S] `pdf-parser.py`, `peepdf-3`; [E] `box-js`, SpiderMonkey (for decoding only, in an isolated environment). `T1059.007`
- [ ] **Embedded files** (`/EmbeddedFile`, `/Filespec`) are extracted and each processed as a child. [S] `pdf-parser.py --extract`, `pdfdetach -saveall`. `T1027.009`
- [ ] **URI and link annotations, forms and `/SubmitForm` targets, QR images.** *Why:* The vast majority of phishing PDFs carry no active content; they contain only a link (often a clickable area covering the whole page) or a QR code. Forms are used for credential harvesting. [S] `pdf-parser.py -s /URI`, `pdfx`, `pdftotext`, `pdfimages -all` + `zbarimg`. `T1566.001`, `T1566.002`
- [ ] **The `/Launch` action and its arguments.** *Why:* A direct command execution attempt. [S] `pdf-parser.py -s /Launch`. `T1204.002`
- [ ] **Font and image parser exploit artefacts** (JBIG2, TrueType). *Why:* Rarely seen, but a high-value indicator in targeted attacks. [S] YARA, ClamAV. `T1203`
- [ ] **Metadata:** Producer/Creator, XMP. The typical producers of phishing kits are used for clustering. [S] `exiftool`, `pdfinfo`. `—`

**RE deep-dive note (PDF):** For shellcode inside JS move on to 4.27. Exploit verification requires dynamic analysis on a vulnerable version (Section 12).

---

### 4.9 OneNote (.one / .onepkg)

- [ ] **Embedded files** (`FileDataStoreObject`, on-disk byte order `E7 16 E3 BD 65 26 11 45 A4 C4 8D 4D 0B 7A 9E AC`): .hta/.vbs/.js/.wsf/.bat/.cmd/.ps1/.lnk/.exe/.chm extensions are searched for. Every extracted file is processed as a child. [S] `onedump.py`, `pyOneNote`, `one-extract`. `T1027.009`, `T1204.002`
- [ ] **A "Double click to view" image placed over the embedded file.** *Why:* This is a social engineering trigger. The lure template can be clustered by the image hash (pHash). [S] `onedump.py`, `pyOneNote`. `T1566.001`
- [ ] **Multiple `.one` files** inside a `.onepkg` (CAB). [S] `cabextract`, `7z`.
- [ ] **Context:** Since April 2023 (OneNote 2304) Microsoft blocks embedded files with 120 dangerous extensions. The vector is therefore low-volume in 2024-2026; the risk persists in unpatched or old versions. This is taken into account in risk scoring.

**OneNote magic:** `{7B5C52E4-D88C-4DA7-AEB1-5378D02996D3}`, on disk `E4 52 5C 7B 8C D8 A7 4D AE B1 53 78 D0 29 96 D3` (3.3.1).

---
### 4.10 LNK (Windows Shortcut)

- [ ] **Target path, `COMMAND_LINE_ARGUMENTS`, working directory, `ShowCommand`.** `SW_SHOWMINNOACTIVE` means a hidden window. LOLBin targets: `cmd`, `powershell`, `mshta`, `rundll32`, `conhost --headless`, `forfiles`, `msiexec`, `curl`. *Why:* The LNK itself is a command runner. [S] `LnkParse3`, `LECmd` (Eric Zimmerman), `lnkinfo` (liblnk). `T1204.002`, `T1218`, `T1564.003`
- [ ] **Argument padding (CVE-2025-9491 / ZDI-CAN-25373):** hundreds of spaces (0x20), 0x09 or 0x0A-0x0D at the start of the arguments; an argument longer than 260 characters. *Why:* Hides the command in the Explorer Properties window. Used by many state-sponsored and criminal groups since 2017. Microsoft did not officially treat it as a vulnerability (ADV25258226). Nevertheless it shipped a silent mitigation with the November 2025 Patch Tuesday update (as detected by 0patch): the Properties window now shows the whole Target without truncating at 260 characters. The risk persists on systems that have not received this update. The mitigation only fixes the display; if the user opens the LNK the command still runs. A simple and strong YARA target (consecutive whitespace + a LOLBin). [S] LnkParse3, YARA. `T1027`, `T1036`
- [ ] **IconLocation:** imitating a Word/PDF/folder icon via a `shell32.dll` index; a **remote URL or UNC** icon. *Why:* A remote icon is both a network IOC and an NTLM leak risk. [S] LnkParse3, LECmd. `T1027.012`, `T1036.008`, `T1187`
- [ ] **Environment variable and UNC/WebDAV targets** (`%COMSPEC%`, `\\host@SSL\DavWWWRoot\`). [S] LECmd. `T1105`
- [ ] **Appended payload:** a ZIP/PE/script appended to the end of the LNK. The file size is compared with the parsed size. The LNK reading itself with `findstr`/`type`/PowerShell and extracting a payload from a specific offset is a common APT technique. [S] `binwalk`, `xxd`, LnkParse3 (overlay warning). `T1027.009`
- [ ] **ExtraData and LinkInfo blocks (a CTI gold mine):** `TrackerDataBlock` (MachineID/NetBIOS name; a **MAC address** that can be derived from the Droid volume/file IDs), `PropertyStoreDataBlock`, `KnownFolderDataBlock`, `EnvironmentVariableDataBlock`, `ConsoleDataBlock`, LinkInfo (volume serial, drive type, network share), creation times, SID. *Why:* These blocks leak data about the attacker's build machine and link LNKs produced on the same machine. They can be manipulated as a false flag. [S] `LECmd --all`, `LnkParse3 -a`. `—` (CTI artefact)

**RE deep-dive note (LNK):** The appended payload offset is read from the `findstr`/`Get-Content -Tail` logic in the command line and cut out of the file statically.

---

### 4.11 Disk images (ISO / IMG / VHD / VHDX / DMG)

- [ ] **The content is listed and extracted without mounting.** [S] `7z l -slt` / `7z x`, `isoinfo -l -R -J`, `xorriso`, `guestfish --ro` / `qemu-nbd` (VHD/VHDX), `qemu-img info`. `T1553.005`
- [ ] **Hidden files and the classic triad:** a visible LNK + a hidden DLL/EXE/BAT + a decoy document. *Why:* The "LNK → hidden loader" chain (Qakbot, IcedID, BumbleBee patterns) and side-loading packages. [S] `7z l -slt` (Attributes), `isoinfo`. `T1564.001`, `T1574.001`
- [ ] **DLL side-loading set:** a signed legitimate EXE and a malicious DLL in the same directory (see 3.7). [S] HijackLibs, `sigcheck`. `T1574.001`
- [ ] **An `autorun.inf`** file. [S] text editor.
- [ ] **Volume metadata:** volume label, creation tool (ImgBurn, `mkisofs`, `oscdimg`, PowerISO, Python `pycdlib`), timestamps. *Why:* Builder and actor clustering. [S] `isoinfo -d`, `exiftool`. `—`
- [ ] **Inconsistency between UDF and ISO9660; multiple file systems.** *Why:* Parser-differential evasion; different tools see different content. [S] `7z`, `isoinfo`. `T1027`
- [ ] **MOTW context:** the problem of files inside ISO/IMG not receiving MOTW was patched in November 2022 with CVE-2022-41091. Remember that VHD(X) and some third-party mounting/archiving tools may behave differently. The current picture of MOTW bypass via containers is in Section 9.

---

### 4.12 Archives (ZIP / RAR / 7z / CAB / TAR / GZ / XZ / ACE / ARJ)

- [ ] **The content is listed before extraction:** names, sizes, compression ratio (zip bomb check), timestamps, attributes, archiver version fields, ZIP extra fields, comments. [S] `7z l -slt`, `unzip -lv`, `zipinfo -v`, `zipdump.py`. `T1027.001`
- [ ] **Password protection.** The password is usually in the e-mail body or in an image, and is itself an IOC. [S] `7z l` (Encrypted = +). `T1027.013`
- [ ] **Entries containing path traversal (`..\`), absolute paths, symlinks, NTFS ADS.** *Why:* Persistence can be achieved by writing to the Startup folder during extraction (the WinRAR CVE-2025-8088 / CVE-2025-6218 class; the distinction is in Section 9). [S] `7z l -slt`, `unrar lt`, `zipdump.py`, a custom Python script. `T1203`, `T1547.001`
- [ ] **A file + folder with the same name, and a trailing space in the extension** (the WinRAR CVE-2023-38831 class). [S] `zipdump.py`, hex editor. `T1203`
- [ ] **Nested archives** (7-Zip MOTW propagation, CVE-2025-0411), inner file names with **homoglyph extensions**. [S] `7z l -slt`. `T1553.005`
- [ ] **ZIP structure anomalies:** mismatch between the Local File Header and the Central Directory, **concatenated ZIPs** (an active evasion method in 2024-2025), prepended data. *Why:* Different archivers show different content. [S] `zipdump.py`, `zipdetails`, `binwalk`, `unblob`. `T1027`
- [ ] **Binary padding:** an inflated single file (500 MB and more with zero padding). *Why:* Used to exceed AV/sandbox size limits. [S] `debloat`. `T1027.001`
- [ ] **File names with double extensions, long whitespace and RTLO.** [S] `7z l`, `xxd`. `T1036.007`
- [ ] **`.inf`/`.cpl` files inside a CAB** (`control.exe`/`expand` chains). [S] `cabextract -l`. `T1218.002`
- [ ] **Safe extraction:** every archive is extracted into a separate, empty directory (`7z x -o<dir>`), a `noexec` mount is used and overwrites are prevented. Every extracted file is processed as a child.

---

### 4.13 Installers and SFX (NSIS, Inno Setup, InstallShield, WiX burn, Advanced Installer, Squirrel, 7z/RAR/WinZip SFX)

- [ ] **The installer type was determined.** *Why:* Needed to choose the right extraction tool. [S] DIE.
- [ ] **The content was extracted without running it.** *Why:* The real payload is inside the installer. [S] 7-Zip, `innoextract`, UniExtract2.
- [ ] **The installation script was extracted:** `Exec`, `System::Call`, plugin DLLs (`System.dll`) and persistence commands are examined.
  - **NSIS:** Current 7-Zip opens NSIS files but **does not extract the `[NSIS].nsi` script**. Script extraction exists only in 7-Zip versions **9.34-15.05**; this old version must be installed separately and in isolation. The extracted script is an approximate decompile output.
  - **Inno Setup:** For details see the Inno row in Section 5 (`innounp` + IFPSTools).

  `T1204.002`
- [ ] **SFX configuration:** `;!@Install@!UTF-8!` blocks, `RunProgram=`, `Setup=`. *Why:* Shows which file will be run. [S] 7-Zip, strings.
- [ ] **Trojanised legitimate installer check** (SEO poisoning, malvertising). A hash and content diff against the original vendor installer is done. [S] `diffoscope`. `T1195.002`, `T1608.006`
- [ ] **A legitimate RMM tool + actor configuration** (ScreenConnect, AnyDesk, Atera, SimpleHelp, NetSupport). *Why:* The payload is legitimate software; **the IOC is the configuration** (relay/instance URL, ID). An RMM with an actor configuration is evaluated as **Malicious**, not PUA. [S] strings, config file. `T1219`

---

### 4.14 MSI

- [ ] **The tables were examined:** `CustomAction`, `InstallExecuteSequence`, `Binary`, `File`, `Registry`, `Property`. [S] `msiinfo` / `msidump` (msitools), `lessmsi`, Orca (Windows), `oledump.py` (an MSI is an OLE file). `T1218.007`
- [ ] **The CustomAction `Type` value was decoded as a bitmask.** A raw value (e.g. 3078, 1250) cannot be interpreted by looking it up directly in a table. **The low 6 bits** (`Type & 0x3F`) give the base type:

  | Base type | Meaning |
  |---|---|
  | 1 | DLL (from the Binary table) |
  | 2 | EXE (from the Binary table) |
  | 5 | JScript (from the Binary table) |
  | 6 | VBScript (from the Binary table) |
  | 18 | EXE (from the File table) |
  | 34 | EXE (with Directory/working dir) |
  | 37 | JScript **inline** (code in the `Target` column) |
  | 38 | VBScript **inline** (code in the `Target` column) |
  | 50 | EXE (from a path in a Property) |
  | 51 | Property set |

  **The upper bits are flags:** `0x40` continue (ignore the return code), `0x80` async, `0x400` in-script (**deferred**), `0x800` **NoImpersonate**. NoImpersonate means a deferred action runs as **SYSTEM** and is high risk. Example: 3078 = 6 (VBScript/Binary) + 0x400 + 0x800. The types most often seen in static detection are 6/38 and the EXE types. [S] `msidump`, `lessmsi`. `T1218.007`, `T1059.005`, `T1059.007`
- [ ] **Blobs in the `Binary` table** (DLLs, scripts) and **embedded CABs** were extracted. [S] `msidump -s`, `lessmsi x`, `msiextract`, 7-Zip. `T1027.009`
- [ ] **The signature** was checked (3.7). `msiexec /i http...` references in external scripts were taken as network IOCs. `T1105`
- [ ] **RMM content** was checked (4.13).

---

### 4.15 MSIX / AppX / App Installer

- [ ] **`AppxManifest.xml`:** Publisher, the `runFullTrust` capability, EntryPoint, `Extensions`. *Why:* Full trust means unrestricted native code execution. The Publisher is a clustering pivot. [S] `7z`/`unzip`, `MakeAppx unpack`. `T1204.002`
- [ ] **Package Support Framework (PSF):** `startScript`/`scriptPath`, `PsfLauncher`, `StartingScriptWrapper.ps1` in `config.json`. *Why:* This is the PowerShell execution method of current MSIX campaigns (fake software download sites, malvertising). [S] inspecting `config.json`. `T1059.001`
- [ ] **Signature:** `AppxSignature.p7x`; the match between the Publisher and the certificate subject (3.7). `T1553.002`
- [ ] **Remote package URIs in the `.appinstaller` XML** were taken as network IOCs. `T1105`
- [ ] **Historical context (past mitigation):** the `ms-appinstaller:` protocol handler was **disabled by default on 28 December 2023** (App Installer 1.21.3421.0) after abuse by several financially motivated actors. This vector is now historical. The current risk is the **directly downloaded signed MSIX + PSF with PowerShell** chain.

---

### 4.16 MSC (MMC snap-in console file)

- [ ] **The XML structure** (`<MMC_ConsoleFile>`) and JS/VBScript in the `StringTable` are searched for. [S] text editor, XML parser. `T1218.014`
- [ ] **The GrimResource pattern:** a `res://apds.dll/redirect.html` reference. *Why:* Reported by Elastic Security Labs in June 2024: an old XSS in `apds.dll` allows code execution in the MMC context. Used for initial access and evasion; delivered inside a container or archive. [S] grep. `T1218.014`, `T1203`
- [ ] **ActiveX / `MMC20.Application` / `ExecuteShellCommand` references** and embedded obfuscated script (layers are resolved per 4.5). [S]. `T1059.005`, `T1059.007`

---

### 4.17 Windows shortcut derivatives (.url / .library-ms / .searchConnector-ms / .scf)

- [ ] **`.url` (`[InternetShortcut]`):** `URL=file://...` or UNC paths, `IconFile=\\host\...`, `WorkingDirectory`. *Why:* Used to pull a payload over WebDAV and to leak the NTLM hash. [S] text editor. `T1187`, `T1204.002`, `T1105`
- [ ] **`.library-ms` / `.searchConnector-ms` (XML):** `\\IP@SSL\DavWWWRoot\` and similar remote UNC/WebDAV locations in the `<url>`, `<simpleLocation>` fields. *Why:* CVE-2025-24054 leads to an NTLM hash leak with these files. The vulnerability was patched in March 2025 and exploited shortly afterwards in phishing against government institutions (Check Point); the file usually arrives inside a ZIP. [S] XML parser. `T1187`
- [ ] **`.scf` (`[Shell]`):** `IconFile=\\host\share\...`. *Why:* An NTLM leak when the folder is viewed (an old but still seen method). [S]. `T1187`
- [ ] **Remote hosts were reported as network IOCs, UNC paths as NTLM leak indicators.**

---

### 4.18 Java (JAR / class / JNLP)

- [ ] **`META-INF/MANIFEST.MF`:** `Main-Class`, `Premain-Class`/`Agent-Class`/`Launcher-Agent-Class`, `Class-Path`; signature files. *Why:* Shows the entry point and Java agent behaviour. [S] `unzip -p`, `jar tf`. `T1059`
- [ ] **In the decompiled code:** `Runtime.exec`, `ProcessBuilder`, `URLClassLoader`, `defineClass`, reflection, `ScriptEngine`. *Why:* Command execution and dynamic class loading (STRRAT, jRAT/Adwind, Qealler). [S] jadx, CFR, Procyon, Vineflower/Fernflower, Recaf, JD-GUI, Bytecode Viewer, `javap -c -p`. `T1059`, `T1620`
- [ ] **Obfuscator** (Allatori, Zelix KlassMaster, Stringer, custom) and encrypted resources/config. [S] Recaf, java-deobfuscator, Threadtear. `T1027.013`
- [ ] **Embedded resources:** config, a second-stage JAR, a DLL. [S] 7-Zip, `binwalk`. `T1027.009`
- [ ] **A standalone `.class` file:** `CAFEBABE` + the major version check (the distinction rule in 3.3.1). [S] `javap -v` (parsing only).
- [ ] **Remote JAR URLs in JNLP XML.** [S]. `T1105`

---

### 4.19 Android (APK / AAB / DEX)

The ATT&CK column in this section follows the Mobile matrix.

- [ ] **`AndroidManifest.xml` (binary XML):**
  - Permissions: `SEND_SMS`/`READ_SMS`, `BIND_ACCESSIBILITY_SERVICE`, `BIND_DEVICE_ADMIN`, `REQUEST_INSTALL_PACKAGES`, `SYSTEM_ALERT_WINDOW`, `QUERY_ALL_PACKAGES`, notification listener, `RECEIVE_BOOT_COMPLETED`
  - Exported components and receivers

  *Why:* Banker and spyware capabilities are read from here. The accessibility + overlay combination is high risk. [S] `apktool d`, `aapt2 dump badging/permissions`, androguard, MobSF (static mode). `T1453`, `T1417`, `T1636`
- [ ] **The signing certificate** was checked (3.7). `T1655`
- [ ] **Dynamic code loading and packers:** `DexClassLoader`/`InMemoryDexClassLoader`, an encrypted DEX in `assets/` or `res/raw/`, `lib/<abi>/*.so` (decrypt), Jiagu/Bangcle/DexGuard/DexProtector/Arxan. *Why:* The real payload is often in a second stage. [S] APKiD, jadx, `binwalk`, Ghidra (4.3 for `.so`). `T1407`, `T1406`
- [ ] **Target app package lists and web inject URLs.** *Why:* Show the targeting (country/sector). [S] jadx, strings. `T1417.002`
- [ ] **C2 channels:** Firebase, Telegram bot tokens, WebSocket, fixed IPs, DGA. Tokens are used for takedown notices to the relevant platform (OP-9). [S] jadx, grep. `T1437`, `T1481`
- [ ] **Malformed ZIP/manifest.** *Why:* Some families deliberately break apktool. [S] jadx (more tolerant), manual fixing.
- [ ] **Known family check.** [S] APKiD, Quark-Engine, YARA (DEX module), Koodous (hash lookup).

**RE deep-dive note (Android):** The entry points are `Application.attachBaseContext`/`onCreate` and `JNI_OnLoad`. If there is a native string decryption routine, escalate to RE (Section 12).

---

### 4.20 CHM (Compiled HTML Help)

- [ ] **The decompiled HTML/JS content was examined.** [S] `7z x`, `chmextract`, `extract_chmLib`. `hh.exe -decompile` invokes the target application, so it is only used in an isolated Windows VM and marked [D]. `T1218.001`
- [ ] **HH Control ActiveX:** `CLSID:adb880a6-d8ff-11cf-9377-00aa003b7a11` + a `Command`/`ShortCut` parameter (`",cmd /c ..."`). *Why:* Commands are run via `hh.exe` (North Korea-linked and other groups). [S] grep. `T1218.001`
- [ ] **`mshta`/`powershell`/`cmd` calls and embedded scripts/EXEs** are processed as children.

---

### 4.21 HTML / HTA / HTML smuggling / ClickFix

**Rule:** The file is never opened in a browser. It is examined only with a text editor and parsers.
- [ ] **HTML smuggling:** a large base64/hex/XOR'ed JS string + `new Blob` + `URL.createObjectURL` + `a.download` / `msSaveOrOpenBlob`; assembling the payload client-side with AES (CryptoJS, `crypto.subtle`). *Why:* A ZIP/ISO/EXE is created in the browser, bypassing the network gateway. The blob is decoded statically and processed as a child. [S] `js-beautify`, CyberChef, custom Python decoding. `T1027.006`
- [ ] **ClickFix / FakeCAPTCHA / FileFix patterns:** `navigator.clipboard.writeText`, `document.execCommand('copy')`, fake "verification" steps (Win+R → Ctrl+V → Enter), the copied command (`mshta http`, `powershell -w h`, base64). The **FileFix** variant asks for a paste into the Explorer address bar. The macOS variant has the user paste `osascript` or `curl … | bash` into Terminal. *Why:* One of the fastest-growing initial access techniques of 2025-2026. The copied command turns directly into a Sigma rule (RunMRU, explorer → powershell/mshta). [S] text inspection, grep (`clipboard`, `writeText`). `T1204.004`, `T1059.001`, `T1218.005`, `T1059.002`
- [ ] **Credential phishing kit artefacts:** a `<form action=...>` pointing to an external domain; exfil via the Telegram bot API (`api.telegram.org/bot`); `fetch`/XHR POST; a **target e-mail address** embedded in the URL or hash fragment in base64 (personal data, masked in the report); AitM proxy patterns (Evilginx, EvilProxy, Tycoon 2FA, Mamba 2FA style); a Cloudflare Turnstile gate. [S] grep, YARA. `T1566.002`, `T1557`, `T1056.003`
- [ ] **Obfuscation:** `eval(atob())`, `unescape`, `document.write` chains, JSFuck, the Dean Edwards packer, an AES-encrypted page, anti-debug (`debugger;` loops, devtools detection). [S] `de4js`, `synchrony`, `webcrack`; [E] `box-js`. `T1027`
- [ ] **Redirects and external resources:** meta refresh, `window.location`, iframes; CDN/IPFS gateways, `r2.dev`, `pages.dev`, `workers.dev`, Google Docs/Drive, Dropbox, Notion redirects; hotlinks to target brand logos/fonts. *Why:* When a legitimate service is abused, the domain is a low-quality IOC; the **full URL** is given as the IOC. Hotlinks help with kit clustering. [S] grep, `urlextract`. `T1102`, `T1608.005`
- [ ] **For HTA** see 4.5.

---

### 4.22 SVG

- [ ] **Active content:** `<script>`, `onload`/`onerror`/`onclick`, HTML inside `<foreignObject>`, `<use xlink:href>`, `xlink:href="javascript:"` or a `data:` URI, `window.location`, `atob`. *Why:* E-mail filters count SVG as an "image". SVG phishing and smuggling volume rose markedly in 2025. [S] text editor, XML parser, grep. `T1027.017` (SVG Smuggling; added in March 2025), `T1027.006` if embedded in HTML, `T1059.007`, `T1566.001`
- [ ] **Unusual encoding:** data encoded with word sequences made of business terms (such as "revenue", "risk"). *Why:* In 2025 Microsoft reported an obfuscated SVG campaign assessed to be LLM-generated. [S] manual inspection, CyberChef. `T1027`
- [ ] **For blob/smuggling and phishing patterns** the items in 4.21 apply.

---

### 4.23 E-mail (EML / MSG / MBOX / TNEF)

- [ ] **Headers:** `From`/`Reply-To`/`Return-Path` mismatch, the `Received` chain, the `Message-ID` domain and format, X-Mailer, timestamp consistency, `Authentication-Results` (SPF/DKIM/DMARC/ARC). *Why:* Spoofing and the sending infrastructure are revealed. The X-Mailer and Message-ID format help with campaign clustering. [S] `emldump.py`, `mail-parser`, `eml_parser`, `dkimpy`, MHA (Microsoft Message Header Analyzer). `T1566`, `T1585.002`
- [ ] **MIME structure:** all parts, the match between `Content-Type` and the file name, `Content-Disposition`, `.eml` inside `.eml`, TNEF (`winmail.dat`). Every attachment is processed as a child. [S] `emldump.py -s <n> -d`, `ripmime`, `tnef`/`ytnef`/`tnefparse`. `T1566.001`
- [ ] **Body:** URLs (mismatch between the HTML `href` and the displayed text), URL shorteners, open redirects (the open redirect domain itself is not malicious and carries FP risk), QR images, `data:` URIs, tracking pixels. [S] `urlextract`, `ioc-finder`, `zbarimg`. `T1566.002`
- [ ] **MSG-specific:** OLE property streams, a compressed RTF body, embedded MSGs, OLE attachments. [S] `extract_msg`, `msgconvert`, `oledump.py`. `T1566.001`
- [ ] **Lure and thread hijacking:** language, subject, brand/organisation imitation, urgent language, quoting of past correspondence. *Why:* Thread hijacking points to a compromised mailbox (QakBot/Emotet style). **ATT&CK:** For a reply chain going to external recipients, `T1566.001` + `T1586.002` (Compromised Email Accounts) are used. `T1534` (Internal Spearphishing) is added **only** if the recipient and sender are inside the same organisation.

---

### 4.24 Package and extension formats (npm, PyPI, VSIX, NuGet, browser extensions)

- [ ] **npm (`.tgz`):** `scripts` in `package.json` (`preinstall`/`install`/`postinstall`), obfuscated JS, `child_process`, network calls, a typosquat package name, a maintainer change. [S] `tar -tzf`, text inspection, GuardDog. `T1195.002`, `T1059.007`
- [ ] **PyPI (sdist/WHL):** build hooks in `setup.py`/`pyproject.toml`, `exec`/`base64`/`marshal` in `__init__.py`, `.pth` files (lines starting with `import` are run with `exec()` every time the interpreter starts; PEP 829 gradually moves this to `.start` files from Python 3.15), install-time network calls. [S] `unzip -l`, `tar -tzf`, GuardDog, `ast`. `T1195.002`, `T1059.006`
- [ ] **VSIX / VS Code extension:** `extension.vsixmanifest`, `activationEvents` in `package.json` (`*` or `onStartupFinished`), the `main` script, embedded binaries. [S] `unzip`. `T1195.002`, `T1176`
- [ ] **NuGet:** `.nuspec`, `tools/init.ps1`/`install.ps1`, MSBuild `.targets` files. [S] `unzip`. `T1195.002`, `T1127.001`
- [ ] **Browser extension (CRX/XPI):** `manifest.json` (permissions: `<all_urls>`, `cookies`, `webRequest`, `nativeMessaging`), the background/service worker script, remote code loading. [S] `unzip` (for CRX, skip the `Cr24` header first). `T1176`
- [ ] **Context:** Is the package a new version of a legitimate project (account takeover), or a typosquat? A diff against the previous version is done. [S] `diffoscope`.

---

### 4.25 Payloads embedded in images / media / fonts, and steganography

- [ ] **Data after the format end marker** (JPEG `FF D9`, PNG `IEND`, GIF `3B`). *Why:* A payload or config appended to an image is the most common simple hiding method. [S] `binwalk`, `xxd | tail`, `pngcheck`, `jpeginfo`. `T1027.003`
- [ ] **Data in metadata fields:** base64 or script in EXIF Comment, XMP, the ICC profile, PNG `tEXt`/`zTXt`/`iTXt` chunks. [S] `exiftool -a -G -b`, `pngcheck -v`. `T1027.003`
- [ ] **Polyglots** (GIFAR, JPEG+ZIP, PNG+HTA). [S] `file -k`, `binwalk`, `zipdump.py`. `T1027.009`
- [ ] **Abnormal size** (e.g. a 16x16 icon but 2 MB). [S] `identify`, `exiftool`.
- [ ] **Signs of stego reading on the code side:** `Bitmap.GetPixel`, `LockBits`, PNG chunk reading, LSB extraction. *Why:* The steganography algorithm and key are in the loader code; analysing the image alone is hard. [S] dnSpyEx, IDA, capa. `T1027.003`, `T1001.002`
- [ ] **LSB/statistical analysis if there is no code.** [S] `zsteg` (PNG/BMP), `stegseek`/`steghide` (JPEG), StegExpose.
- [ ] **Stego images hosted on legitimate services** (imgur, archive.org, GitHub). The IOC is given at the **URL path** level. `T1102`
- [ ] **Suspicion of a parser exploit** (libwebp/ImageIO, WMF/EMF, TTF/OTF, `.srt`). [S] YARA, ClamAV. Escalate if suspected. `T1203`
- [ ] **Media** (MP4/MKV/MP3): appended to the end of the container. [S] `binwalk`, `ffprobe` / `mediainfo` (metadata only).

---

### 4.26 Firmware and UEFI

- [ ] **Component extraction:** file systems (SquashFS, CramFS, JFFS2, UBI/UBIFS), bootloader (U-Boot), kernel, rootfs; LZMA/gzip fragments. [S] `binwalk -Me` (in a separate directory), `unblob`, `ubi_reader`, `jefferson`, `sasquatch`, `ofrak`. `T1542`, `T1601`
- [ ] **Architecture and base address detection for a bare-metal blob.** On Cortex-M the first word of the vector table is the SP and the second is the Reset handler. Endianness is also determined. *Why:* With the wrong base address, xrefs come out bogus. [S] `cpu_rec`, `rbasefind`/`basefind2`, Ghidra SVD-Loader.
- [ ] **A diff against the vendor's known-good image.** *Why:* The most reliable method of implant detection. [S] `diffoscope`, `radiff2`, hash comparison. `T1601.001`
- [ ] **Inside the rootfs:** `/etc/passwd`/`shadow` (hardcoded accounts), init scripts, unexpected binaries, `telnetd`/`dropbear` on a new port, SSH keys, cron. *Why:* APT campaigns against edge devices (VPNs, firewalls, routers) were very intense between 2023 and 2026. [S] `firmwalker`, EMBA, FACT. `T1078.001`, `T1505`
- [ ] **UEFI:** the DXE driver list, NVRAM variables, Secure Boot state, known bootkit GUIDs and signatures (LoJax, MosaicRegressor, CosmicStrand, BlackLotus). [S] UEFITool, `uefi_r2`, efiXplorer (IDA), CHIPSEC (dump mode), YARA UEFI rules. `T1542.001`, `T1542.003`
- [ ] **The state of the signature and integrity verification mechanism.** `T1553`

---

### 4.27 Shellcode and extension-less / unknown blobs

- [ ] **Entropy profile, byte histogram and a magic scan at all offsets (carving).** *Why:* Distinguishes shellcode, firmware and encrypted data. [S] `binwalk`, `binwalk -E`, `unblob`, `foremost`, `bulk_extractor`, `cpu_rec`, Binary Refinery. `T1027.009`
- [ ] **Shellcode indicators:**
  - GetPC patterns: `E8 00 00 00 00` (`call $+5; pop`), `fnstenv [esp-0xC]`
  - PEB access: x86 `64 A1 30 00 00 00` (`fs:[0x30]`); x64 `65 48 8B 04 25 60 00 00 00` (`gs:[0x60]`)
  - API hash constants, `FC E8` prologues, `syscall` instructions

  Exploit shellcode **may** be null-free; a payload decrypted by a loader has **no** null-free requirement, so the null-free criterion is not used on its own. [S] `xorsearch -W`, capa (`--format sc32`/`sc64`), YARA; [E] `scdbg`, Speakeasy. `T1620`
- [ ] **Searching for a PE encoded with XOR/ROL** (known-plaintext: `MZ`, `This program`, `http`). [S] `xorsearch`, `XORStrings`, Binary Refinery (`xor`, `autoxor`), `xortool`, CyberChef (XOR brute). (`bbcrack`/balbuzard belong to the Python 2 era and are unmaintained; use them only labelled "legacy tool".) `T1027.013`, `T1140`
- [ ] **Known framework beacon/config structures:** Cobalt Strike, Sliver, Havoc, Brute Ratel, Mythic, Metasploit, Donut, sRDI. *Why:* If a known stager is recognised, the need for RE often disappears. For config and watermark extraction see 6.7-6.8. [S] `1768.py` (Didier Stevens), CobaltStrikeParser, `dissect.cobaltstrike`, `donut-decryptor`. `T1071.001`, `T1573`
- [ ] **Fileless fragments that have lost their context** (taken from the registry/WMI/file system by the EDR). The original location and source telemetry are recorded. `T1027.011`
- [ ] **If nothing is recognised:** the file is matched with its context (where it came from, which process wrote it, which files are next to it). *Why:* It may be a config or encrypted data file; meaningless without the loader. The key is often in a sibling file. Source: EDR telemetry, the parent process.

**RE deep-dive note (shellcode):** Loaded raw into the disassembler with the correct architecture, bitness and base address. For `scdbg` the correct start offset is chosen. Details are in 6.1 and 6.7.

---
## 5. Toolchain by Language / Compiler Ecosystem (canonical table)

Toolchain, packer and wrapper detection is done in one step; DIE gives all of them in a single run. **The installer and wrapper decision** (PyInstaller, NSIS, Inno, Electron) is made **before** the packer decision. Other sections refer to this table for language-specific tool choice.

| Ecosystem | Static detection indicators | Toolchain | Notes / pitfalls |
|---|---|---|---|
| **MSVC / MinGW / Clang (C/C++)** | Rich header, CRT functions, `.pdata`, RTTI (`.?AV`); in MinGW `__mingw_*` and `.CRT` | [S] IDA/Ghidra/Binary Ninja + FLIRT/FunctionID, ClassInformer (RTTI), OOAnalyzer | The class hierarchy is recovered with RTTI. |
| **.NET (C#/VB.NET/F#)** | CLR header, `mscoree.dll!_CorExeMain`, metadata streams (`#~`, `#Strings`, `#US`, `#Blob`, `#GUID`) | [S] dnSpyEx, ILSpy, dotPeek, de4dot (+de4dot-cex), NETReactorSlayer, `monodis`, dnlib/AsmResolver scripts | **R2R:** IL is still present, normal tools work. **Single-file bundle:** extracted with `sfextract` or ILSpy. **NativeAOT:** no IL; native RE is needed and it is a matter for escalation. The first place to examine is `<Module>.cctor`. |
| **Go** | `.go.buildinfo` (`\xff Go buildinf:`); the pclntab magic (`FB FF FF FF` 1.2, `FA FF FF FF` 1.16, `F0 FF FF FF` 1.18, `F1 FF FF FF` 1.20+); `runtime.*`, `main.main`; strings are not null-terminated (ptr + len) | [S] GoReSym (functions, types, modules, Go version), redress, IDA 8+ Go support, Ghidra GolangAnalyzer, AlphaGolang; for garble GoStringUngarbler ([E]) | Module paths and dependencies in `buildinfo` are valuable; C2 frameworks (Sliver, Merlin) are often recognised only from the module path. Whether `-trimpath` was used is checked. **garble:** symbol names are hashed and literals are decoded at run time, but since the pclntab cannot be removed, structural information is recovered. imphash is meaningless in Go; gimphash is used. |
| **Rust** | `rust_panic`, `/rustc/<commit-hash>/library/...` paths, `.cargo/registry/src/` crate paths, `core::panicking` | [S] IDA/Ghidra + Rust demangler (v0/legacy), `rustbininfo` | The rustc version is found from the commit hash and **signatures are generated for that version's std library** (FLIRT/Ghidra FIDB). Crate names and versions give capability hints (`reqwest`, `aes-gcm`, `tokio`). |
| **Nim** | `NimMain`, `NimMainModule`, `nimGC_*`, `sysFatal`, `@m...` mangled names, `.nim` file paths | [S] IDA/Ghidra + Nim demangle scripts, `nimfilt` | Nim strings are length-prefixed. |
| **Zig / D** | Runtime strings, panic messages | [S] DIE, strings, Ghidra | Ecosystem support is limited; library signatures have to be generated by hand. |
| **Delphi / C++Builder** | `Borland`/`Embarcadero` strings, `TObject`, VMT structures, `PACKAGEINFO`/`DVCLAL` resources, the `.itext` section, the fixed timestamp `0x2A425E19` | [S] IDR (Interactive Delphi Reconstructor), DeDe, Ghidra Dhrake scripts, IDR → IDA map | **DFM form resources** give event handler names (`Button1Click` etc.). Start the analysis here. |
| **VB6** | `MSVBVM60.dll` import, `ThunRTMain`, the `VB5!` signature | [S] VB Decompiler (Pro), Semi VBDecompiler, P32Dasm, IDA `vb.idc` | First determine **P-Code or Native**. On a P-Code sample a native disassembler gives misleading results. |
| **AutoIt** | The `AU3!EA06` / `AU3!EA05` marker, `>>>AUTOIT SCRIPT<<<`, the `SCRIPT` RCDATA resource | [S] **AutoIt-Ripper** (EA05/EA06); myAut2Exe only for the old EA05; [D] Exe2Aut (runs the sample and hooks it to dump the script; not static) | The extracted script often contains a second obfuscation layer (`Chr()`, `BinaryToString`). That layer is resolved per 4.5. |
| **PyInstaller** | The cookie `MEI\x0c\x0b\x0a\x0b\x0e` in the overlay, `pyiboot01_bootstrap`, `PYZ-00.pyz`, `pythonXY.dll` | [S] `pyinstxtractor-ng` → `.pyc` → the version table below | Bytecode encryption (`--key`) was removed in **PyInstaller 6.0**. Encrypted PYZ and taking the key from `pyimod00_crypto_key` apply only to samples built with **pre-6.0** versions. The Python version is determined from the `pythonXY.dll` name or the `.pyc` magic. |
| **py2exe / cx_Freeze / Nuitka** | py2exe: the `PYTHONSCRIPT` resource; cx_Freeze: `library.zip`; Nuitka: `nuitka` strings, `__compiled__` | [S] `unpy2exe`, `unzip`; Ghidra/IDA for Nuitka | **Nuitka** compiles Python code to C; native RE is needed and it is a matter for escalation. |
| **PyArmor** | `pyarmor_runtime`, `__pyarmor__` | [S] PyArmor research tools (limited) | The bytecode is encrypted; the limit of static analysis. A matter for escalation. |
| **Electron / NW.js** | `resources/app.asar`, `electron.asar`, the `main` field in `package.json`, `app.asar.unpacked/` | [S] `@electron/asar extract` (**installed in advance and offline**; `npx` pulls packages from the network and does not work in an isolated VM; the old `asar` package is deprecated), the 7-Zip Asar plugin; for JS `webcrack`, `synchrony`, `de4js`, Prettier | `.asar` is not ZIP (Pickle header). The most critical files are `preload.js` and the main process code. If there is V8 bytecode (`.jsc`, bytenode), [S] View8 is used. |
| **Node SEA / `pkg`** | Node SEA: `NODE_SEA_BLOB`; `pkg`: `/snapshot/` paths | [S] `pkg-unpacker`, blob extraction | If the snapshot has only bytecode, View8 is used. |
| **NSIS** | The `.ndata` section, `Nullsoft` strings, `EF BE AD DE` + `NullsoftInst` in the overlay | [S] 7-Zip (a current version for files; **9.34-15.05 for the `[NSIS].nsi` script**, installed in isolation) | Script extraction was removed in later 7-Zip versions; check this before concluding "no script". `Exec`, `System::Call` and plugin DLLs are examined. |
| **Inno Setup** | `Inno Setup Setup Data`, `rDlPtS`, `zlb\x1a` markers | [S] `innoextract` (files), `innounp -x -m` (`install_script.iss` + `CompiledCode.bin`), **IFPSTools** (PascalScript bytecode → disassembly/decompile) | The `[Code]` section is stored as PascalScript **bytecode** (`CompiledCode.bin`). There is no verifiable decompiler called "isx". |
| **MSI / MSIX / ClickOnce / SFX** | OLE + `!_StringData`; MSIX = ZIP + `AppxManifest.xml`; the SFX overlay | [S] `lessmsi`, `msidump`, `msiinfo`/`msiextract`, Orca, 7-Zip | Decoding the MSI CustomAction bitmask is in 4.14. |
| **Java (JAR/class)** | `PK` + `META-INF/MANIFEST.MF`; class magic `CAFEBABE` + major version | [S] jadx, CFR, Procyon, Vineflower/Fernflower, Recaf, JByteMod, `javap -c -p`, java-deobfuscator, Threadtear | Allatori/Zelix/Stringer string decrypt methods are resolved with Recaf or java-deobfuscator. |
| **Android (APK/AAB/DEX)** | Binary XML manifest, `classes*.dex`, `lib/<abi>/*.so`, `assets/` | [S] apktool (manifest/smali), jadx(-gui), androguard, APKiD (packer/obfuscator/compiler), `dex2jar`, `aapt2 dump`, Ghidra/IDA (`.so`); [E] `simplify` (deobfuscation with Dalvik emulation) | An encrypted DEX in `assets/` is a dropper indicator. A native string decryption routine is an RE trigger. |
| **Office VBA / p-code / XLM** | `vbaProject.bin`, the `_VBA_PROJECT` stream, `xl/macrosheets/` | [S] olevba, oledump (`-p plugin_vba_*`), pcodedmp + pcode2code, `msoffcrypto-tool`; [E] XLMMacroDeobfuscator, ViperMonkey | The stomping check is in 4.6. |
| **Scripts** | Shebang, language keywords, encoding | The table in 4.5 | Layers are resolved one by one; the S/E distinction is kept. |
| **Shellcode** | GetPC, PEB walk, API hash loops, `syscall`/`sysenter`, stack strings | [S] IDA/Ghidra/Binary Ninja raw load (choosing arch/bitness/base correctly), FLARE `shellcode_hashes`; [E] `scdbg`, Speakeasy | Cobalt Strike, Metasploit, Donut and sRDI stubs are recognised (6.7). |

**Python `.pyc` decompiler choice (by version):**

| Python version | Primary | Alternative | Note |
|---|---|---|---|
| ≤ 3.8 | `uncompyle6` (up to 3.8), `decompyle3` (3.7-3.8) | `pycdc` | The most mature support is in this range. |
| 3.9 - 3.12+ | `pylingual`, `pycdc` (partial support) | Reading bytecode with `pydisasm` / `xdis` | `uncompyle6`/`decompyle3` do not work or give wrong output on these versions. Most modern PyInstaller samples are built with 3.10-3.12. If decompilation fails, the bytecode is read directly. |

> If the web service version of `pylingual` is used, this counts as an **upload** and the OP-1/OP-2 rules apply. For targeted samples a local installation is preferred.

---

## 6. L3 Reverse Engineering

**Entry condition:** one of the triggers in Section 12.1 and acceptance of the handover package in 12.2.
**Exit:** the return package in 12.4 and the quality gate (6.12).
**Project setup:**
- The correct loader, architecture and base address are chosen (for a raw blob this is done by hand).
- Wait for auto-analysis to finish.
- Type libraries are loaded: Windows SDK/DDK, Go/Rust/ObjC types; IDA TIL, Ghidra GDT, BN type libraries.
- The analysis options are recorded.
- OP-6 is applied: Lumina push, VT plugins and the symbol server are off.

**Tools:** [S] IDA Pro (+Hex-Rays), Ghidra (+FIDB/BSim, PyGhidra/Ghidrathon), Binary Ninja, **radare2 / rizin + Cutter** (Cutter has been **rizin**-based since 2020; the Ghidra decompiler comes with rz-ghidra).

### 6.1 Packer / protector detection and static unpacking

**Detection:**

- [ ] **Signature-based detection was done.** *Why:* Gives a fast preliminary classification, but can miss modified packers. [S] DIE (`diec -d -e`, heuristic), YARA packer ruleset, Exeinfo PE, Manalyze.
- [ ] **Heuristic indicators were checked:** few imports + `VirtualAlloc`/`VirtualProtect`/`LoadLibrary`/`GetProcAddress`; the EP in the last section or outside `.text`; an RWX section; a raw = 0 / large virtual section; few strings; a high-entropy overlay; abnormal section names. *Why:* Catches custom crypters without signatures. [S] PEStudio, PE-bear, capa (`packed` rules).
- [ ] **A packer was distinguished from a virtualising protector.** *Why:* The cost of static analysis is very different, and the investment decision is made accordingly.
  - **Native:** Themida/WinLicense (`.themida`, `.winlice`), VMProtect (`.vmp0/1`, VM handlers, push/call dispatcher patterns), Enigma, Code Virtualizer, Obsidium, ASProtect
  - **.NET:** ConfuserEx, .NET Reactor, Eazfuscator, SmartAssembly, Babel, Agile.NET, Dotfuscator
  - **Go:** garble · **JS:** obfuscator.io · **Python:** PyArmor · **Android:** Jiagu, Bangcle, DexProtector, Arxan

  [S] DIE, `de4dot -d`, APKiD, YARA.
- [ ] **Binary padding was trimmed.** Before loading into the disassembler, an inflated overlay or section is trimmed with [S] `debloat`. *Why:* Prevents tools from crashing and timing out.

**Static unpacking ladder (tried top to bottom):**

| Rung | Technique | Label | Tool |
|---|---|---|---|
| U1 | **UPX (original):** `upx -d` (on a copy). If it fails, the `UPX!` magic, `l_info`/`p_info` and the section names are repaired to their original values and it is tried again. | [S] | `upx -d`, hex editor, `upx-recovery-tool` |
| U2 | **Simple crypter stub:** the decryption loop is recognised statically (XOR/RC4/AES/LZNT1/aPLib/LZMA), the key and encrypted blob are extracted and decrypted offline. | [S] | IDA/Ghidra, CyberChef, Binary Refinery (`xor`, `rc4`, `aes`, `aplib`, `lznt1`, `lzma`), Python |
| U3 | **.NET:** clean-up with de4dot; ConfuserEx-Unpacker/ConfuserExTools for ConfuserEx variants; NETReactorSlayer for .NET Reactor. A resource loaded with `Assembly.Load(byte[])` is decrypted statically. | [S] (may be [E] depending on the tool) | de4dot(-cex), NETReactorSlayer, dnSpyEx, dnlib scripts |
| U4 | **Unpacking via emulation:** the stub is emulated with a limited step count. The written memory regions (VirtualAlloc + write) are dumped and PE unmapping/alignment is done. | **[E]** | Speakeasy (memory dump option; verify the flag name against `speakeasy -h` for the version used), Qiling, Unicorn + capstone, unipacker |
| U5 | **Post-dump repair:** section raw/virtual alignment, rebuilding the IAT from the emulator's API log, fixing the EP, checksum. | [S] | PE-bear, `pe_unmapper`, a LIEF script, Scylla logic |
| U6 | **Virtualiser (VMProtect/Themida/Code Virtualizer):** **Full devirtualisation is not the goal.** The goal is to recover the VM entry/exit points, non-virtualised functions, strings and imports. Partial devirtualisation is done only if needed. **Go/no-go at hour 4:** most of the time it is more economical to reach the unprotected payload or move to dynamic analysis. | [S]/[E] | VMPAttack, NoVmp (a **research tool** specific to certain VMProtect 3.x versions, with limited maintenance), Triton, Miasm |
| U7 | **Ecosystem-specific limits:** PyArmor (encrypted bytecode), Nuitka (compiled to C), garble (literals decoded at run time), NativeAOT | — | Section 5 |

- [ ] **A record was kept for every layer:** layer number, method, key, offset, output hash (the 2.2 table). *Why:* Provides reproducibility; every layer is a separate signature candidate. Clustering hashes are recomputed for the unpacked layer.

### 6.2 Pre-EP and alternative entry points (cross-platform)

Malicious code is often "before the EP" or at alternative entry points. All of the following points are listed and marked separately:

| Platform | Point | How it is found |
|---|---|---|
| PE | **TLS callbacks** (the `AddressOfCallBacks` array), `DllMain` (DLL_PROCESS_ATTACH), CRT initialisers (`_initterm` tables) | PE-bear, IDA `TlsCallback_N`, Ghidra |
| PE (service/driver) | `ServiceMain`, `DriverEntry` + the IRP dispatch table | Exports, `IoCreateDevice` xrefs |
| ELF | `.preinit_array`, `.init_array`, `.init`, `.ctors`, `DT_INIT`; `__attribute__((constructor))` for `.so` | `readelf -d`, IDA/Ghidra |
| Mach-O | `__mod_init_func`, `__init_offsets`, ObjC `+load` | `otool -s`, Ghidra ObjC analyzer |
| .NET | `<Module>.cctor` (module initializer), static constructors | dnSpyEx |
| Android | `Application.attachBaseContext` / `onCreate`, `JNI_OnLoad`, `RegisterNatives` | jadx, Ghidra |
| Script/Office | Auto-exec macros, `Workbook_Open`, the `Auto_Open` defined name, HTA `window_onload` | olevba, text |

**Navigation strategy:**

- [ ] **The real start was found.** Descend from the CRT stub to `main`/`WinMain`/`DllMain`/`ServiceMain`/`DriverEntry`.
- [ ] **Top-down and bottom-up were applied together.** Bottom-up: go backwards from xrefs to interesting APIs and strings (`CreateRemoteThread`, `InternetConnect`, `CryptDecrypt`, `RegSetValueEx`, sockets). Top-down: descend from the main loop. [S] xrefs, call graph, Ghidra Function Call Trees.
- [ ] **A points-of-interest (POI) inventory was produced:** crypto constants, API hashing loops, the PEB → `Ldr` → `InMemoryOrderModuleList` → export walk, string decryption routines, large switches (command dispatcher), network functions. *Why:* In most families 5-10 functions explain everything. [S] capa `-v` (address list), findcrypt, Ghidra scripts.
- [ ] **Functions were sorted by xref count.** The most-called original (non-library) functions are usually string decryption, API resolution or alloc wrappers. *Why:* High yield in a short time. [S] IDAPython / Ghidra script.
- [ ] **Data structures were recovered:** the config struct, the C2 packet header, the command table, vtables. The struct is defined and applied to all its uses. [S] IDA Local Types, Ghidra Data Type Manager, ClassInformer, OOAnalyzer.
- [ ] **Stack and inline strings were decoded** (`mov byte [ebp-x], 'a'` sequences, SSE constants). [S] FLOSS, the IDA StackStrings plugin.
- [ ] **Wrappers and thunks were named automatically;** IAT pointers were filled in after dynamic resolution. [S] IDAPython, Ghidra script.
- [ ] **Decompiler output for critical routines (crypto, parsing) was verified against the disassembly.** Calling conventions, wrong types and dead code caused by opaque predicates are checked. *Why:* Decompiler errors lead to wrong config extraction. [S] Hex-Rays microcode explorer, Ghidra P-code, cross-checking with more than one decompiler.

### 6.3 Separating library code

- [ ] **Separation with signatures was done:** FLIRT (CRT, OpenSSL, zlib, mbedTLS, Boost, libcurl, cpprest), Ghidra FunctionID/FIDB + BSim, Binary Ninja WARP/Signature Kit, Lumina (private or pull-only, in line with OP-6). *Why:* 60-90% of the code may be library code. Analyst time should go to the original code. **This step is mandatory before writing a YARA rule;** otherwise you get FP-prone rules that catch legitimate Go/OpenSSL binaries. [S]
- [ ] **If there are no signatures, signatures were generated from the right compiler/library version** (`sigmake`, FIDB generation). For Rust, std signatures from the commit hash; for Go, GoReSym symbols. [S]
- [ ] **A diff against a known version or the previous variant was done.** *Why:* New capabilities and changed config/crypto routines are found quickly. The result is reported to CTI as family evolution. [S] BinDiff, Diaphora, Ghidra Version Tracking, BSim.

### 6.4 Deobfuscation

| # | Technique | Static indicator | Approach and tool | ATT&CK |
|---|---|---|---|---|
| OB-1 | **String encryption** | Few readable strings + a small, frequently called function (XOR/ADD/ROL, RC4, AES, custom), an offset+len table, stack strings | [S] FLOSS (static), rewriting the decrypt function in Python; [E] collect the arguments at every xref and call the function with Unicorn/Speakeasy/flare-emu, writing the result to the IDB as a comment | `T1027`, `T1140` |
| OB-2 | **API hashing** | A loop with constant DWORD comparisons + an export table walk. Algorithms: ROR13 (Metasploit `block_api`), djb2 (`5381`), FNV-1a (`0x811C9DC5` / `0x01000193`), CRC32, sdbm, Murmur, custom + an XOR seed | [S] FLARE `shellcode_hashes` (`shellcode_hash_search.py`), HashDB (IDA/BN/Ghidra, OALabs), hashing DLL export lists with your own hash to build an enum. The algorithm and seed are each a family signature and a YARA target. | `T1027.007` |
| OB-3 | **Dynamic API resolution and syscalls** | `GetProcAddress` + encrypted names, PEB walks, `LdrGetProcedureAddress`, direct/indirect syscalls (SSN resolution: Hell's Gate / Halo's Gate patterns) | [S] capa, searching for the `syscall` instruction, SSN → NT function mapping tables (j00ru syscall tables) | `T1027.007`, `T1106`, `T1562.001` |
| OB-4 | **Control-flow flattening (CFF)** | A large dispatcher loop + a state variable + a switch; OLLVM/Tigress traces | [S] D-810 (IDA microcode), HexRaysDeob, Ghidra/BN de-flattening scripts; symbolic state tracking with Miasm/angr | `T1027` |
| OB-5 | **Opaque predicates and junk code** | Always-true/false conditions (`x*(x+1) % 2 == 0`), `jz`/`jnz` pairs going to the same target, overlapping instructions, `jmp $+1` | [S] Manual undefine/code fixing, NOP-ing scripts, D-810, Triton/Miasm (proving predicates with SMT) | `T1027` |
| OB-6 | **MBA (Mixed Boolean-Arithmetic)** | Complex arithmetic/boolean expressions | [S] SiMBA, GAMBA, msynth, D-810 MBA rules | `T1027` |
| OB-7 | **Custom VM** | A fetch-decode-dispatch loop, a handler table, a bytecode blob | [S] The VM architecture is extracted and, if needed, a bytecode disassembler is written (only if mandatory); Triton, Miasm, VTIL | `T1027` |
| OB-8 | **.NET obfuscation** | Name mangling, `<Module>.cctor` + a decrypt method, proxy delegates, control flow, resource encryption, anti-tamper (method body encryption) | [S] `de4dot --strtyp delegate --strtok <token>`, dnSpyEx, dnlib/AsmResolver (rewriting the algorithm is preferred over static invocation), EazFixer, OldRod (KoiVM) | `T1027` |
| OB-9 | **Java/Android** | ProGuard/R8 (names), DexGuard/Allatori (strings), calls via reflection, decryption moved into native code | [S] jadx deobfuscation mode, Recaf, java-deobfuscator; [E] `simplify` | `T1027` |
| OB-10 | **Script obfuscation** | Invoke-Obfuscation patterns, obfuscator.io (string array rotation + decoder), VBS `Chr()` chains, BAT `%var:~x,y%` | [S] PowerShell AST parsing, `webcrack`, `synchrony`, CyberChef, Binary Refinery, `batch_deobfuscator`; [E] PSDecode/PowerDecode, the `IEX`→print technique | `T1027.010`, `T1140` |

**Emulation principles ([E]):**
- Only the target function is emulated.
- Memory and registers are initialised, APIs are stubbed, a step limit is set.
- Network and file access are turned off (OP-7).
- Results are written to the IDB as comments or names.
- The finding is labelled `emulated` in the report.

**Tools:** Unicorn, Speakeasy, Qiling, flare-emu, Dumpulator (minidump-based; used if a dump exists), Ghidra `EmulatorHelper`.

- [ ] Every deobfuscation step was scripted (IDAPython / PyGhidra / BN API) and put into the `scripts/` repository. *Why:* Can be reapplied to variants within minutes.

### 6.5 Anti-analysis indicators (with a bypass note for the dynamic team)

| # | Category | Static indicators | ATT&CK |
|---|---|---|---|
| AA-1 | **Anti-debug (API)** | `IsDebuggerPresent`, `CheckRemoteDebuggerPresent`, `NtQueryInformationProcess` (ProcessDebugPort `0x7`, ProcessDebugObjectHandle `0x1E`, ProcessDebugFlags `0x1F`), `NtSetInformationThread(ThreadHideFromDebugger 0x11)`, `OutputDebugString` tricks, `CloseHandle` with an invalid handle | `T1622` |
| AA-2 | **Anti-debug (structural, API-less)** | PEB `BeingDebugged` (`fs:[0x30]+2` / `gs:[0x60]+2`), `NtGlobalFlag` (x86 `+0x68`, x64 `+0xBC`, mask `0x70`), heap flags, `int 2D`, scanning for `int 3` / `0xCC`, hardware breakpoint checks (`GetThreadContext` → Dr0-Dr7), `rdtsc`/`QueryPerformanceCounter`/`GetTickCount` time deltas, SEH/VEH traps, checks inside a TLS callback. These checks do not show up in strings and imports. | `T1622` |
| AA-3 | **Anti-VM / sandbox** | `VBoxGuest`, `vmtoolsd`, `vmhgfs`, `HARDWARE\ACPI\DSDT\VBOX__`, `qemu-ga`; **MAC OUI:** `08:00:27` (VirtualBox), `00:0C:29` and `00:50:56` (VMware), `00:15:5D` (Hyper-V), `52:54:00` (QEMU/KVM); the `cpuid` hypervisor bit (ECX bit 31) and vendor string (`VMwareVMware`, `KVMKVMKVM`, `Microsoft Hv`); the VMware backdoor port `0x5658` (`VX`); WMI (`Win32_ComputerSystem`, `Win32_BIOS`, `Win32_PortConnector`); disk/RAM/CPU/uptime/resolution/mouse movement/recently used files; user/machine name blacklists; `SbieDll.dll`, `cmdvrt32.dll` | `T1497.001`, `T1497.002`, `T1497.003` |
| AA-4 | **Analysis tool detection** | Process/window name lists (`x64dbg`, `ida`, `wireshark`, `procmon`, `fiddler`). These lists are often **hashed with the same algorithm as the API hashing.** | `T1497.001`, `T1518.001` |
| AA-5 | **Geofencing / language checks** | `GetUserDefaultUILanguage`, `GetKeyboardLayoutList`, `GetSystemDefaultLangID`, CIS language IDs (`0x419` etc.), IP-geo service URLs (distinguished from connectivity checks, 7.3) | `T1614.001`, `T1480` |
| AA-6 | **Delays / timing** | Long `Sleep`/`NtDelayExecution`, `WaitForSingleObject` loops, API hammering, date-based kill switches | `T1497.003` |
| AA-7 | **Anti-disassembly / anti-decompile** | Overlapping instructions, fake `jmp` targets, changing the return address with `call`+`pop`, corrupt headers, invalid .NET metadata, decompiler-breaking Java bytecode | `T1027` |
| AA-8 | **Self-integrity / anti-tamper** | CRC/hash over its own code, a `.text` checksum, .NET anti-tamper | `T1027` |
| AA-9 | **EDR/AV evasion** | `ntdll` unhooking (reading from disk or via `\KnownDlls\`), ETW patching (`EtwEventWrite`), AMSI bypass (`AmsiScanBuffer` patch, `amsiInitFailed`), direct/indirect syscalls, `SetProcessMitigationPolicy`, PPID spoofing (`PROC_THREAD_ATTRIBUTE_PARENT_PROCESS`), BYOVD | `T1562.001`, `T1134.004`, `T1068` |

**Tools:** [S] capa (anti-analysis rules), FLOSS, YARA (`anti_dbg`/`antivm` rules), the al-khaser / Pafish reference lists, IDA/Ghidra instruction pattern search.

- [ ] **An output table was produced for every technique:**

  | Technique | Location (address/function) | Trigger condition | Result (exit / infinite loop / fake behaviour) | Bypass note for the dynamic team |
  |---|---|---|---|---|
  | e.g. VM MAC check | `0x401A20` `mw_check_env` | If the MAC OUI list matches | Silent exit | The sandbox NIC OUI must be set to a physical vendor |

- [ ] **The bypass notes were carried over into the dynamic team's sandbox configuration:** language/locale, uptime, user interaction, run time, network simulation, MAC/hardware profile (12.3).
- [ ] **AA-9 findings were marked as detection opportunities.** These are high-confidence EDR/Sigma and YARA targets (Section 10).

### 6.6 Recognising crypto and compression, tracking keys

- [ ] **A constant-based scan was done:** the AES S-box (`63 7C 77 7B…`) / T-tables / Rcon; the DES S-box; the Blowfish P-array (`0x243F6A88`); MD5 init (`0x67452301`, `0xEFCDAB89`); SHA-1 (`0xC3D2E1F0`); SHA-256 (`0x6A09E667`, the K table `0x428A2F98`); CRC32 (`0xEDB88320`); the TEA/XTEA delta (`0x9E3779B9`); ChaCha/Salsa (`expand 32-byte k`); Curve25519; `RSA1` (`BCRYPT_RSAPUBLIC_MAGIC`); a standard or **custom base64 alphabet** (a custom alphabet is almost always config encoding). [S] findcrypt-yara (IDA/Ghidra), signsrch, capa, YARA crypto signatures.
- [ ] **Constant-less algorithms were searched for:** RC4 (a KSA swap loop with 256 iterations, `i = (i+1) & 0xFF`), single/multi-byte and rolling XOR, custom LCGs, ROL/ROR. *Why:* The most common ones in malware contain no constants; pattern recognition is needed. [S] capa (`encrypt data using RC4 PRGA/KSA`), manual inspection.
- [ ] **OS and library crypto APIs and their parameters were extracted:**
  - CryptoAPI: `CryptAcquireContext`, `CryptImportKey`, `CryptDeriveKey`, `CryptDecrypt`; ALG_IDs `CALG_AES_256 0x6610`, `CALG_RC4 0x6801`, `CALG_SHA_256 0x800C`
  - CNG: `BCryptOpenAlgorithmProvider`, `BCryptGenerateSymmetricKey`, `BCryptDecrypt`
  - .NET: `RijndaelManaged`, `AesCryptoServiceProvider`, `Rfc2898DeriveBytes`
  - Java: `Cipher.getInstance("AES/CBC/PKCS5Padding")`
  - OpenSSL / mbedTLS / libsodium (recognised with FLIRT)

  *Why:* The mode, padding and KDF parameters are read directly from the calls. [S]
- [ ] **Compression was recognised:** zlib/deflate (`78 9C`/`78 DA`), LZNT1/Xpress (`RtlDecompressBuffer` format codes `0x2`/`0x3`/`0x4`), aPLib (`AP32` or headerless), LZMA (`5D 00 00`), LZ4, QuickLZ, Brotli, gzip. *Why:* Payloads and configs are mostly stored with a "compress + encrypt" chain. [S] Binary Refinery (`zl`, `lznt1`, `aplib`, `lzma`, `lz4`, `decompress`), CyberChef.
- [ ] **The key was tracked.** The arguments of the crypto call are traced backwards: key pointer → `.data`/`.rdata`/resource/overlay/stack; length; IV (fixed, zero or the first 16 bytes of the data); mode (ECB/CBC/CTR/GCM tag). [S] IDA/Ghidra data flow, Ghidra Decompiler Parameter ID.
- [ ] **The source of the key was determined (CR-5):** Is it fixed, derived (PBKDF2, MD5(string), SHA256(hostname)), or **bound to the machine** (volume serial, MachineGuid, user name)? *Why:* If the key cannot be extracted statically, which input it depends on is documented. A machine-bound key is an **escalation trigger** (Section 12): victim host information or dynamic analysis is needed.
- [ ] **Asymmetric keys were extracted:** an embedded public key (PEM, DER, `RSA1` blob, raw modulus) and its fingerprint. *Why:* Helps campaign clustering (the same operator key). In ransomware it is used to assess the possibility of recovery. [S] `openssl`, Python `cryptography`, Binary Refinery.

### 6.7 Payload and shellcode extraction

- [ ] **Payload sources were mapped:** resources, overlay, a `.data` blob, .NET resources/manifest resources, Java/Android `assets`/`res/raw`, base64/hex/char arrays inside scripts, Office OLE objects, steganography, the URL it would be downloaded from (statically only the URL is recorded; nothing is downloaded). [S] PEStudio, Resource Hacker, binwalk, dnSpyEx, jadx, oledump, Binary Refinery (`carve`, `carve-pe`, `xtp`).
- [ ] **The loader logic was traced:** `VirtualAlloc` → copy/decrypt → `VirtualProtect(PAGE_EXECUTE_*)` → `CreateThread` or callback abuse (`EnumWindows`, `CertEnumSystemStore` etc.); in .NET `Assembly.Load` + `EntryPoint.Invoke`; in PowerShell `[Reflection.Assembly]::Load`. *Why:* Determines the format of the payload (PE, shellcode, .NET, DLL) and the decryption chain. [S] `T1620`, `T1055`
- [ ] **Reflective DLL / manual mapping indicators were searched for:** a `ReflectiveLoader` export, a loop searching for its own PE header (searching backwards for `MZ`/`PE`), relocation processing, an import resolution loop. [S] capa (`load-code/pe`). `T1620`
- [ ] **Framework stubs were recognised:**
  - **Cobalt Strike:** config XOR key **`0x69` = CS 3.x, `0x2E` = CS 4.x**; `MZARUH` / reflective loader traces. The **watermark (customer ID)** is extracted together with the config; for the attribution trap see 8.3.
  - **Metasploit:** ROR13 `block_api`
  - **Donut:** the instance struct, Chaskey/Maru hashes
  - **sRDI**, PE-to-shellcode, Sliver/Havoc/Brute Ratel traces

  [S] `1768.py`, CobaltStrikeParser, `dissect.cobaltstrike`, `donut-decryptor`, YARA framework rules; [E] `scdbg`. `T1071.001`, `T1573`
- [ ] **The extracted payload was hashed,** its parent relationship recorded and it was fed into the 2.2 loop.

### 6.8 Config extraction

**First "where and how" (RE), then "what, schema and QA" (CTI):**

- [ ] **The location of the config was determined:** a `.data` blob, a resource (`RCDATA` or a custom name), the overlay, a .NET static field/resource, Java `assets/`, a blob written to the registry, a blob + marker appended to the end of the PE. [S]
- [ ] **An offline decryption chain was built** (e.g. base64 → XOR → RC4/AES → decompress). The CyberChef recipe or Binary Refinery pipeline is added to the report. [S]
- [ ] **The target fields were extracted and named:**
  - C2: host, port, URI, protocol, User-Agent, headers; backup/fallback C2; DGA seed and algorithm
  - **Campaign / botnet / affiliate ID**, build ID and version
  - Mutex, encryption keys, public key, proxy
  - Install path, persistence name, kill date / kill switch, sleep/jitter
  - Target lists (web injects, wallets, processes), Telegram/Discord tokens
  - Cobalt Strike watermark and malleable profile
  - For ransomware: the ransom note, the extension list, excluded directories, a note on the possibility of recovery
- [ ] **A ready-made extractor was used for a known family** and the result was cross-validated against what was found by hand. Differences are noted as a new variant. **Tools:**
  - CAPEv2 parsers
  - DC3-**MWCP**
  - CCCS **MACO** (standard output schema)
  - **configextractor-py** (combines MACO/MWCP/CAPE parsers)
  - CERT.PL **malduck**
  - RATDecoders
  - `1768.py`
  - The Assemblyline ConfigExtractor service
- [ ] **If there is no extractor, one was written:** the location is triggered with YARA and decoded with Python; written to fit the MACO/MWCP template. *Why:* Scales to the family's later samples.
- [ ] **Extractor QA was done:** tested on at least **3-5 independent samples**; it raises an **explicit error** on a missing or wrong field. *Why:* Silent failure (extracting the wrong C2) is the most dangerous outcome. [S] pytest, family samples from MalwareBazaar.
- [ ] **The output was stored in a standard schema** (MACO JSON, the MISP `malware-config` object). The campaign/affiliate ID, public key fingerprint and watermark were each marked as a clustering pivot. [S] PyMISP.
- [ ] **Whether the key or watermark is shared/leaked was checked.** Cracked Cobalt Strike watermarks and the default keys of leaked builders are used by many unrelated actors. *Why:* Prevents attribution errors (8.3). Specific watermark values are used only after verification against vendor reports and community lists such as MISP.

### 6.9 Capability extraction and manual verification of capa results

| # | Capability | Static indicators | ATT&CK / MBC |
|---|---|---|---|
| CP-1 | **Process injection** | `OpenProcess` + `VirtualAllocEx` + `WriteProcessMemory` + `CreateRemoteThread`/`NtCreateThreadEx`/`QueueUserAPC`/`SetThreadContext`+`ResumeThread`; process hollowing (`CREATE_SUSPENDED` + `NtUnmapViewOfSection`); section mapping (`NtCreateSection`/`NtMapViewOfSection`); early-bird APC; module stomping; on Linux `ptrace(PTRACE_POKETEXT)`, `process_vm_writev`, `/proc/<pid>/mem`, `memfd_create` | `T1055.*`, `T1055.012`, `T1620` |
| CP-2 | **Persistence** | Run/RunOnce, `Winlogon\Shell/Userinit`, IFEO, `CreateService`, `ITaskService`/`schtasks`, WMI subscriptions, Startup, COM hijack (`InprocServer32`), search-order hijack; Linux: cron, systemd, `.bashrc`, `ld.so.preload`, `authorized_keys`; macOS: LaunchAgents/Daemons, Login Items; Android: `BOOT_COMPLETED`, device admin | `T1547.001`, `T1543.003`, `T1053.005`, `T1546.003`, `T1546.015`, `T1574.001` |
| CP-3 | **C2 protocol** | Network APIs (WinINet/WinHTTP/`ws2_32`/libcurl/Go `net/http`/.NET `HttpClient`/Java `OkHttp`); URI, User-Agent and header templates; packet structure (magic, length, command ID, encryption); beacon/sleep/jitter; DNS tunnelling (`DnsQuery_A`, TXT); DGA (date seed, TLD list); domain fronting; social media/paste/Telegram/Discord APIs; certificate pinning | `T1071.*`, `T1573`, `T1568.002`, `T1102`, `T1090.004` |
| CP-4 | **Command set** | A table of command ID, function (shell, upload/download, screenshot, keylog, SOCKS, self-delete, update, uninstall) and input/output format for each handler | `T1059`, `T1105`, `T1113`, `T1090` |
| CP-5 | **Credential access / discovery / collection** | LSASS (`MiniDumpWriteDump`, `comsvcs.dll`), browser DB paths (`Login Data`, `Cookies`, `logins.json`), DPAPI (`CryptUnprotectData`), wallet paths, keylogging (`GetAsyncKeyState`, `WH_KEYBOARD_LL`), `BitBlt`, clipboard, system discovery | `T1003.001`, `T1555.003`, `T1056.001`, `T1113`, `T1115`, `T1082` |
| CP-6 | **Impact** | An encryption loop (`FindFirstFile` + an extension list + crypto), `vssadmin delete shadows` / `Win32_ShadowCopy`, `bcdedit`, wipers (`\\.\PhysicalDrive0`, disk IOCTLs) | `T1486`, `T1490`, `T1561` |
| CP-7 | **Lateral movement / propagation** | `WNetAddConnection2`, `NetShareEnum`, service creation, WMI remote execution, RDP, SSH brute-force dictionaries, exploit modules (CVE mapping only) | `T1021.*`, `T1570`, `T1110` |

- [ ] **The mapping level was kept as tactic → technique → sub-technique → procedure.** The procedure is the family-specific implementation detail (command line pattern, parent-child chain). *Why:* The procedure level is valuable for detection engineering and clustering. [S] ATT&CK Navigator layer, `mitreattack-python`; MBC (e.g. `B0001 Debugger Detection`, `C0027 Encrypt Data`).
- [ ] **capa verification (mandatory):** go to the address of every capa match; check whether it is real use or dead code / library code / statically linked CRT. What capa missed (hashed APIs, obfuscated calls) is added by hand. *Why:* capa produces false positives in library code and false negatives under obfuscation. [S] capa explorer (IDA/Ghidra).
- [ ] **Out-of-scope capabilities were marked** (e.g. a lateral movement module exists but is disabled in the config). *Why:* The risk is assessed correctly.
- [ ] **The C2 protocol specification was extracted:** fields, magic, length, encryption, beacon size, URI/UA/header order, JA4 hints. *Why:* A direct input for Suricata rules (10.4) and infrastructure pivoting.

### 6.10 Evidence kind label

Every capability, IOC and ATT&CK mapping carries one of the following labels (report, MISP comment, STIX `description`):

| Label | Meaning | Confidence effect |
|---|---|---|
| `static-config` | Obtained directly from the decrypted config | Highest |
| `static-code` | Verified in the code flow (xref, data flow) | High |
| `emulated` | Obtained with an [E] step | High-medium (the method is declared) |
| `decoded-string` | Seen in a decoded string; code use not verified | Medium |
| `static-string` | Seen as a plain string | Low-medium |
| `inferred` | Indirect inference (presence of an import, name similarity) | Low |

The IOC source hierarchy is consistent with this table: `config-extracted` > `decoded-string` > `plain-string` > `inferred`.

### 6.11 Misleading artefact warnings

- [ ] **Decoy C2:** a URL in plain sight may be a decoy; the encrypted one is the real C2. The role is marked in both cases.
- [ ] **Connectivity-check domains** (google.com, ipify, ip-api, `www.msftconnecttest.com`) **are not blocked.** Their role is marked as `connectivity-check`.
- [ ] **Fake PDBs, fake Rich headers, fake language strings and comments** may be false flags (8.3).
- [ ] **Dead code and fake imports:** unused APIs are not reported as capabilities (the 6.9 verification).
- [ ] **Legitimate URLs:** Microsoft/Google URLs inside a sample may be connectivity tests or template leftovers; they go through the FP filter (7.2).
- [ ] **Leaked builders / open-source code:** code similarity does not mean actor similarity (8.3).

### 6.12 Documentation and the RE quality gate

**Documentation:**
- [ ] **The naming convention was applied:** the prefixes `mw_`, `cfg_`, `c2_`, `crypto_`, `str_decrypt`, `api_resolve` for functions; `g_` for global data; `MW_CONFIG`, `C2_PACKET_HDR` for structs. Library names coming from signatures are not touched.
- [ ] **Comments and tags were added:** a summary was written for important functions. Decrypted strings were added as repeatable comments at xref points. `[ANTI-DBG]` and `[ANTI-VM]` tags and bookmarks were used.
- [ ] **The project file was stored:** IDB/I64, Ghidra GZF/`.gpr` or Ghidra Server, BNDB. The file name contains the SHA256 + date + analyst and is versioned. [S] Git LFS, Ghidra Server, IDA Teams.
- [ ] **Scripts were stored together with test samples:** string decryption, API hash resolution, config extractor, unpacker and naming scripts.
- [ ] **An uncertainty statement was written:** unverified hypotheses ("probably a DGA") and points that cannot be resolved statically (a machine-bound key, a module coming from the server) were marked explicitly.

**RE quality gate ("done" criteria):**
- [ ] The real format and all layers were identified, hashed and the lineage written.
- [ ] The packer/protector was detected; it was unpacked, or why it could not be was documented.
- [ ] The language/compiler and the toolchain used were recorded.
- [ ] Library code was separated; the original main flow was named.
- [ ] Strings and API hashes were resolved (or their being out of scope was justified).
- [ ] Anti-analysis techniques were listed with location and trigger condition; bypass notes are ready.
- [ ] Crypto algorithms, key/IV sources and config fields were extracted.
- [ ] Capabilities were mapped to ATT&CK/MBC; capa results were verified by hand; evidence kind labels were added.
- [ ] The IOC list is ready. **If existing rules do not catch the sample**, at least one verified YARA rule and, if needed, Sigma/Suricata candidates are ready. If no rule was written, the reason was justified.
- [ ] The IDB/GZF, scripts and report were archived. The reproducibility test passed: another analyst can repeat the config/IOC extraction with only the report and the scripts.
- [ ] If the time-box ran out without a result, it was handed over to the dynamic team **with a specific question** (12.3).

### 6.13 Debloating and large-file hygiene

- [ ] **Inflated files (> 100 MB, or with a zero/repeat-padded overlay or section) were trimmed before analysis.** Both the original and the trimmed copy are hashed. [S] `debloat`.
- [ ] **The pumping method was reported:** the padding location (overlay, `.rsrc`, fake section) and the padding pattern. *Why:* These can be used in YARA conditions (`filesize`, `math.entropy`). `T1027.001`

---
## 7. IOC Extraction, Normalisation and Quality

### 7.1 IOC types to extract

| Type | Example | Source | Tool |
|---|---|---|---|
| **File** | Hashes of the whole artifact tree (parent and children), file name pattern | 3.1, 2.2 | Hash script |
| **Network** | URL, domain, IP (v4/v6), port, URI path, User-Agent, HTTP header order, TLS SNI, JA3/**JA4/JA4S** (from the config), server-side **JARM** (for pivoting only) | Strings, config, script | [S] `iocextract`, `ioc-finder`, CyberChef, FLOSS |
| **Host** | File path, registry key, mutex, named pipe, service name, scheduled task name, WMI consumer name | Strings, script, capa, config | Manual + regex |
| **Identity / account** | E-mail address, Telegram bot token / chat ID, Discord webhook, crypto wallet address, `.onion` | Stealer/ransomware config | Regex, CyberChef |
| **Code signing** | Certificate thumbprint, serial, signer, Team ID, APK certificate SHA256 | 3.7 | sigcheck, codesign, apksigner |
| **Clustering artefact** | PDB path, LNK MachineID/MAC, imphash, Rich hash, TLSH, .NET GUID, gimphash, public key fingerprint, campaign ID, watermark | 4.x, 6.8 | Section 8 |
| **TTP (procedure)** | Command line pattern, parent-child chain, file path pattern + ATT&CK ID | 6.9 | ATT&CK Navigator |

### 7.2 Normalisation and FP filtering

- [ ] **Re-fanged and normalised:** domains lowercased, URLs decoded, trailing dots removed, IPv6 brought to canonical form. [S] `iocextract --refang`, script.
- [ ] **The FP filter was applied:** the following were removed from the list:
  - Microsoft, Google and CDN domains
  - PKI/OCSP/CRL URLs (`ocsp.digicert.com`, `crl.microsoft.com`)
  - XML namespace and schema URLs (`schemas.openxmlformats.org`, `schemas.microsoft.com`, `www.w3.org`)
  - OIDs
  - RFC1918 and `127.0.0.1`
  - Strings that look like IPs, such as version numbers (`6.1.7601.1`)

  [S] **MISP warninglists**, the organisation allowlist, Tranco/Umbrella top lists (used cautiously; a popular domain can also be compromised).
- [ ] **For abuse of a legitimate service, the full URL was given as the IOC, not the domain.** These services: Discord CDN, GitHub raw, Dropbox, Google Drive/Docs, pastebin, Telegram, ngrok, trycloudflare, `*.workers.dev`, `*.pages.dev`, `r2.dev`, IPFS gateways. *Why:* Blocking the domain causes business disruption.
- [ ] **For compromised legitimate sites** (WordPress etc.) the URL path was used instead of the domain, and notifying the site owner was considered.
- [ ] **A shared infrastructure check was done:** reverse DNS and ASN (cloud, CDN, VPS, bulletproof hosting); the number of co-hosted domains via passive DNS; whether it is on a PhaaS platform. *Why:* Blocking a shared IP causes business disruption. The "same IP" argument is also misleading in attribution. [S] pDNS (VT, Defender TI, Validin, SecurityTrails, CIRCL), `whois`, ASN lookup.
- [ ] **Personal data was masked:** target e-mail addresses (may be embedded in base64 in phishing kits), victim names, internal hostnames.
- [ ] **A defanged human-readable list and a machine-readable attachment (CSV/JSON/STIX) were prepared separately.** [S] `ioc-fanger`, `iocextract`.

### 7.3 IOC roles and source confidence

Every IOC is assigned a **role**: `c2`, `c2-fallback`, `payload-download`, `exfil`, `phishing-landing`, `decoy`, `connectivity-check`, `legit-service-abuse`, `staging` or `ntlm-leak-target`.

Every IOC also gets a **source kind** (6.10) and a **confidence level** (`high`/`medium`/`low`).

> An IOC with an unknown role is a potential FP. IOCs with the `connectivity-check` and `decoy` roles are marked `to_ids = false` and are not blocked.

### 7.4 Quality and TTL according to the Pyramid of Pain

| Level | IOC type | Lifetime | Detection value | Recommended TTL | Note |
|---|---|---|---|---|---|
| Hash (atomic) | SHA256, MD5 | Very short | Low-medium, zero FP | Long (a hash does not change), but its detection value is short-lived | Still needed for blocking and retrohunting |
| IP (atomic) | C2 IP | Short | Medium; high FP risk on CDN/cloud | 7-30 days | Given with the port and time range |
| Domain (atomic) | C2 domain | Short-medium | Medium | 30-90 days | For subdomains of legitimate services, the URL is given |
| URL / URI path | Full URL, path pattern | Medium | Medium-high | 30-90 days | The path pattern turns into a Suricata/proxy rule |
| Semi-behavioural network/host artefact | User-Agent, JA4/JA4S, JARM, header order, mutex, named pipe, registry/file path, service/task name | Medium-long | High | 90+ days | JA3 alone is FP-prone (shared libraries); JA4+ is more discriminating |
| Tool / code | YARA rule, imphash, TLSH cluster, PDB pattern, certificate | Long | High | Subject to review | Evading it requires rewriting the code |
| TTP | Procedure chain (e.g. LNK → `conhost --headless` → mshta → .NET loader) | Longest | Highest | Tied to the rule life cycle | Turns into Sigma/EDR analytics |

- [ ] The `valid_from`, `valid_until`, `first_seen` and `last_seen` fields were added to every IOC. The MISP **decaying model** was tuned by role and type. *Why:* Old IOCs pass to new owners (domain drops, IP reassignment) and produce FPs.

### 7.5 From IOC to action

| IOC type | Control point | Note |
|---|---|---|
| Hash | EDR hash block, mail gateway, retrohunt | — |
| Domain / URL | Proxy, DNS RPZ, mail gateway URL rewrite | For a legitimate service, the full URL is used |
| IP | Firewall / Suricata `iprep` / dataset | After the shared infrastructure check |
| Mutex, named pipe, path, registry | EDR custom IOC, hunting query | — |
| Procedure | Sigma / EDR analytics | Section 10 |
| Certificate | WDAC/AppLocker deny, revocation notice to the CA | OP-9 |

---

## 8. CTI: Clustering, Similarity, Attribution and False Flags

> This track is **triggered** (10.1) and is not part of SOC triage. **Clustering and attribution are done on the unpacked layer;** the hashes of the packed layer only cluster the packer/crypter.

### 8.1 Similarity metrics and their pitfalls

| # | Method | What it catches | Strength | Pitfall | Tool / search |
|---|---|---|---|---|---|
| SIM-1 | **imphash** | Variants from the same source or build environment | Simple, searchable | **Very high collision** on files with few imports (packers, Go, Delphi, **.NET**: all `mscoree.dll!_CorExeMain`); also collides with legitimate software | `pefile`, VT `imphash:` |
| SIM-2 | **ssdeep** | Near content | Widely supported | Meaningless on packed/encrypted files; sensitive to size differences | `ssdeep`, VT `ssdeep:` |
| SIM-3 | **TLSH** | Structural similarity and distance | More robust than ssdeep, indexable | Unreliable on small files; the threshold must be calibrated per file type | `tlsh`, MalwareBazaar, VT `tlsh:` |
| SIM-4 | **Rich header hash** | The same development environment | The environment may stay the same even if the code changes | A **fake Rich header** is a known false-flag method (Olympic Destroyer, 2018); absent in MinGW/Go/Delphi | `pefile`, VT `rich_pe_header_hash:` |
| SIM-5 | **Authenticode certificate** | The same operator or supplier | A very strong pivot | Stolen certificates show up with several actors; there are intermediaries selling "certificate services" (a shared supplier does not mean a shared actor) | VT `signature:`, `osslsigncode` |
| SIM-6 | **PDB path** | User name, project name, language, directory layout | High attribution value | Can be deleted or faked; common user names like "Admin", "user" are meaningless | VT content search (`content:"<pdb fragment>"`) or YARA retrohunt (do not assume a special `pdb:` modifier in VT; verify against the VT documentation before publishing) |
| SIM-7 | **Toolchain artefacts** | Compiler/CRT version, Go `buildinfo` (module paths, `-trimpath`), Rust crate list and user path | Source path leaks are common in Go/Rust | Not discriminating for common toolchains | DIE, GoReSym, `rustbininfo`, gimphash |
| SIM-8 | **.NET TypeLib GUID / MVID / TypeRef hash** | The same VS project (TypeLib), the same build (MVID) | Very high precision | In RATs forked from public GitHub (AsyncRAT, Quasar etc.) the same GUID shows up with thousands of different operators: **it shows the family, not the actor** | `dnfile`, VT |
| SIM-9 | **Code reuse** | Function-level similarity (crypto routines, custom protocols, string encryption, error messages, typos) | One of the weightiest technical pieces of evidence in attribution | Open-source or leaked code (Conti, Babuk, the LockBit 3.0 builder, Mirai, Gh0st, PlugX, Quasar) is found with many actors. **Threshold:** CRT/library functions do not count; similarity is looked for in original crypto/protocol/command handling functions | BinDiff, Diaphora, Ghidra BSim, Intezer, KTAE (commercial), `mquery` |
| SIM-10 | **YARA retrohunt** | Past samples, campaign scope | The most flexible method | Depends on rule quality | VT Retrohunt/Livehunt, MalwareBazaar YARA, `mquery` |
| SIM-11 | **Lure and document artefacts** | LNK TrackerDataBlock MachineID/MAC, Office RSIDs/template/author, ISO volume label/tool, ZIP extra fields, EML X-Mailer/Message-ID format, a shared decoy hash, the pHash of a OneNote overlay image | Actors often forget to clean these | Deliberate manipulation is possible | LECmd/LnkParse3, `exiftool`, `oleid` |
| SIM-12 | **Config pivots** | Campaign/affiliate/botnet ID, public key fingerprint, encryption key, CS watermark | Separates operators | **The CS watermark attribution trap:** watermarks belonging to cracked or leaked Cobalt Strike copies are shared by many unrelated actors. The default keys of leaked builders are in the same situation. A watermark alone is not evidence of an actor. | MISP `malware-config`, community watermark lists |
| SIM-13 | **Infrastructure pivots** | WHOIS patterns, registrar, NS, TLS certificates, JARM/JA4X, favicon hash, HTML title, header order, open directory structure, C2 panel fingerprint | Expands from a static C2 to infrastructure | Shared hosting, bulletproof hosting and Cloudflare mislead; active scanning carries OPSEC risk (OP-3) | Censys, Shodan, FOFA, Validin, crt.sh, urlscan, Hunt.io |

### 8.2 Clustering workflow

- [ ] **High-precision pivots were chosen from the seed sample:** certificate, TypeLib GUID (if not an open-source RAT), config campaign ID, a unique PDB, a unique mutex, a custom YARA rule.
- [ ] **The "at least two independent signals" rule was applied:** a single signal counts as "possible relationship"; two or more independent signals count as "related" (e.g. TLSH proximity + the same config encryption key).
- [ ] **The cluster was modelled as a graph** (sample ↔ infrastructure ↔ certificate ↔ lure). [S] MISP graph, OpenCTI, Maltego, VT Graph.
- [ ] **The cluster was given a neutral name:** `CLUSTER-YYYY-NNN` (UNC logic). An actor name is **not assigned** until the attribution criteria are met.
- [ ] **The cluster was validated with a timeline:** first-seen, build times, infrastructure registration dates. Variant diffs (6.3) were recorded as family evolution.

### 8.3 Attribution: levels, method and false flags

- [ ] **The attribution level was stated explicitly:** (1) family, (2) campaign/cluster, (3) actor group, (4) sponsor/state. Static analysis alone usually supports levels 1-2. Levels 3-4 require multi-source evidence: infrastructure, victimology, telemetry, OSINT. Framework: the Diamond Model.
- [ ] **ACH (Analysis of Competing Hypotheses) was applied.** At least 2-3 alternative hypotheses are set up (Group A, Group B, a criminal group using the same tool, a false flag) and the consistency of each piece of evidence with each hypothesis is tabulated. *Why:* Reduces confirmation bias.
- [ ] **Evidence was weighted by how costly it is to imitate:**

  | Imitation cost | Evidence types |
  |---|---|
  | Easy | Language strings, PDB, Rich header, timestamps, locale checks, comments |
  | Medium | Tool set, TTPs |
  | Hard | Long-term infrastructure overlap, the specific evolution of a code base, operational mistakes, victimology consistency |

  False flags target cheap evidence.
- [ ] **Known false flag and misleading cases were checked:**
  - Olympic Destroyer (a fake Rich header, artefacts pointing to several groups)
  - Foreign-language strings with faulty transliteration
  - Turla using OilRig infrastructure and tools (2019 NCSC/NSA report)
  - Leaked tools: Shadow Brokers/EternalBlue; the Conti, Babuk and LockBit builders; Cobalt Strike cracks
- [ ] **Shared tool ecosystems were taken into account:** the "digital quartermaster" model (ShadowPad, PlugX, Royal Road), MaaS/RaaS affiliates, crypter-as-a-service, initial access brokers. **Tool similarity is not actor similarity.**
- [ ] **It was noted that overlap in vendor name mappings may be partial** (MITRE Groups, Microsoft, Mandiant UNC/APT, CrowdStrike and other vendor names). A one-to-one mapping is not assumed. [S] MITRE ATT&CK Groups, Malpedia, the MISP threat-actor galaxy.

### 8.4 Confidence level and estimative language

| Level | Definition | Example |
|---|---|---|
| **High** | Several independent, high-quality and hard-to-imitate pieces of evidence; alternative hypotheses largely eliminated | A C2 verified with an extractor + the same unique encryption routine + the same certificate |
| **Moderate** | Reliable but single-source evidence, or alternative explanations are possible | TLSH proximity + similar TTPs, but a family whose code is shared |
| **Low** | Fragmentary, indirect or easily imitated evidence | Only a language artefact in the PDB or only a shared IP |

- **Probability** and **confidence** are expressed separately. Probability is given with the ICD 203 estimative language scale: "almost certain / very likely / likely / unlikely / almost no chance". Confidence is the quality of the evidence base.
- The **Admiralty Code** is used for source and information evaluation: source reliability A-F, information credibility 1-6 (e.g. "B2").
- MISP taxonomies: `estimative-language`, `admiralty-scale`, `confidence-level`.

---

## 9. Current Delivery Trends 2025-2026

> This section has a short life and should be updated **quarterly**. The checklist items themselves are in Section 4; only the "why it matters now" context and verified CVE information are here. No numerical rates are given; only the direction of the trend is stated.

### 9.1 MOTW bypass and container table (single source)

| Vector / CVE | Product | Fix | Verified context | What to look for in static analysis | Section |
|---|---|---|---|---|---|
| **CVE-2022-41091** | Windows (ISO/IMG MOTW propagation) | November 2022 | Before the patch, files inside an ISO did not receive MOTW. The risk persists with VHD(X) and some third-party mounting tools. | The LNK + hidden DLL + decoy triad | 4.11 |
| **CVE-2025-0411** | 7-Zip < 24.09 | 7-Zip 24.09 | In nested archives MOTW was not propagated to the inner archive. In January-February 2025 Russia-linked criminal groups distributed SmokeLoader against Ukrainian targets with double archives using homoglyph extensions (Trend Micro ZDI). | Nested archives, homoglyph extensions | 4.12 |
| **CVE-2025-8088** | WinRAR | WinRAR 7.13 | **Path traversal using ADS.** Exploited as a **zero-day** in targeted attacks by **RomCom** (and Paper Werewolf). | RAR entries with ADS, a Startup path via `..\` | 4.12 |
| **CVE-2025-6218** | WinRAR | WinRAR 7.12 | **A separate** path traversal bug. Later reported as exploited by several groups (GOFFEE, Bitter, Gamaredon). Added to CISA KEV in December 2025. **Not attributed to RomCom.** | Path traversal entries | 4.12 |
| CVE-2023-38831 | WinRAR | 6.23 | A file + folder with the same name. Still exploited on unpatched systems. | The same name + a trailing space | 4.12 |
| Concatenated ZIP | Various archivers | — | Used as parser-differential evasion in 2024-2025. | Mismatch between the LFH and the CD, multiple EOCDs | 4.12 |
| VHD/VHDX | Windows mounting | — | MOTW behaviour can differ by product and version. | Hidden files inside the container | 4.11 |

### 9.2 Other delivery trends

| Trend | 2025-2026 status | Section | ATT&CK |
|---|---|---|---|
| **LNK argument hiding (CVE-2025-9491 / ZDI-CAN-25373)** | Exploited by many state-sponsored and criminal groups since 2017. Microsoft did not officially treat it as a vulnerability (ADV25258226). A silent mitigation came with the November 2025 Patch Tuesday (detected by 0patch, December 2025 reports): the Properties window now shows the whole Target. Effective on systems that have not received the update. The mitigation is display-only; if the LNK is opened the command still runs. LNK remains a first-class vector (icon smuggling, appended payloads). | 4.10 | `T1204.002`, `T1027.012`, `T1036` |
| **ClickFix / FakeCAPTCHA / FileFix** | One of the fastest-growing initial access techniques. Spread from Windows to macOS (`osascript`, `curl \| bash`). FileFix uses the Explorer address bar. The delivery is not a file but an HTML/JS lure. | 4.21 | `T1204.004`, `T1059.001`, `T1059.002`, `T1218.005` |
| **SVG phishing / smuggling** | Volume rose markedly in 2025. Gateways count SVG as an "image". Obfuscated campaigns assessed to be LLM-generated were reported (Microsoft, 2025). | 4.22 | `T1027.017`, `T1027.006`, `T1566.001` |
| **HTML smuggling** | A persistent main vector. The payload is assembled client-side with AES/XOR; CAPTCHA/Turnstile gates are used. | 4.21 | `T1027.006` |
| **MSC / GrimResource** | Since June 2024 (Elastic Security Labs). Code execution inside MMC via the `apds.dll` XSS; delivered inside a container or archive. | 4.16 | `T1218.014` |
| **`.library-ms` / `.url` / `.searchConnector-ms` NTLM leak (CVE-2025-24054)** | Patched in March 2025. Exploited ITW shortly afterwards in phishing against government institutions (Check Point). The file usually arrives inside a ZIP. | 4.17 | `T1187` |
| **MSIX + PSF** | The `ms-appinstaller:` protocol was **disabled by default on 28 December 2023** (App Installer 1.21.3421.0); this is **a past mitigation**. Current risk: a directly downloaded signed MSIX + PSF with PowerShell (malvertising, fake software sites). | 4.15 | `T1204.002`, `T1059.001`, `T1553.002` |
| **MSI / installer + legitimate RMM** | ScreenConnect, SimpleHelp, NetSupport, AnyDesk and Atera are distributed with actor configurations. Here the IOC is the configuration itself. | 4.13, 4.14 | `T1218.007`, `T1219` |
| **OneNote** | After the 2023 peak it fell markedly when Microsoft blocked 120 dangerous extensions in April 2023 (OneNote 2304); this is **a past mitigation**. Rarely seen; could revive. | 4.9 | `T1204.002`, `T1027.009` |
| **The post-macro era** | Since 2022 Microsoft blocks VBA/XL4 macros from the internet by default. Macro use fell but continues in targeted campaigns and against old systems. | 4.6 | `T1204.002`, `T1059.005` |
| **BYOVD** | Killing EDR with signed but vulnerable drivers is common (ransomware preparation). | 4.1, 3.7 | `T1068`, `T1562.001` |
| **Signed but abused binaries** | Stolen or purchased EV/OV certificates; a signed legitimate host EXE for side-loading. | 3.7 | `T1553.002`, `T1574.001`, `T1588.003` |
| **Binary padding** | Files inflated to exceed sandbox and AV size limits. | 6.13 | `T1027.001` |
| **QR (quishing)** | URLs in images in PDFs, Office documents and e-mails evade text filters. | 4.8, 4.23 | `T1566.001`, `T1566.002` |
| **Supply chain packages** | npm, PyPI, VSIX and browser extension campaigns; install hooks. | 4.24 | `T1195.002`, `T1176` |
| **macOS stealers** | Ad-hoc signed Mach-O inside a DMG, run-only AppleScript, Gatekeeper bypass instructions. | 4.4 | `T1059.002`, `T1555.001`, `T1553.001` |
| **Diversification of languages and compilers** | Go, Rust, Nim, Zig, .NET NativeAOT, PyInstaller/Nuitka, Electron, Node SEA/`pkg`, AutoIt. | 5 | `T1027` |
| **SEO poisoning / malvertising** | The context of trojanised installer and MSIX delivery. | 4.13, 4.15 | `T1608.006` |

> **An unverified claim not included in this document:** the late-2025 7-Zip symlink path traversal bugs (CVE-2025-11001/11002) and the ITW exploitation reports about them were not verified in this round. They will not be added without verification from a primary source (Appendix 14.5).

---

## 10. Detection Rule Production (YARA / YARA-X, Sigma, Suricata)

### 10.1 When to write a rule (triggers)

A rule is not written for every sample. A rule is written if **at least one** of the following holds:

- [ ] A new family or a new variant of a known family (the existing config extractor does not work).
- [ ] Existing internal and community rules **do not catch** the sample.
- [ ] A suspected targeted campaign or APT.
- [ ] An ISAC/CERT sharing is planned.
- [ ] A high-value and persistent technique was detected (LNK padding + LOLBin, AMSI/ETW patch, direct syscall stubs, SVG + Blob).
- [ ] The RE team delivered a unique code sequence (return package).

If there is no trigger, the rationale "covered by existing rule X" or "no rule needed" is written to the case record.

### 10.2 YARA / YARA-X principles

| # | Principle | Why | Tool |
|---|---|---|---|
| Y-1 | **Unique and stable artefacts** are chosen: the bytes of the config encryption routine, custom protocol constants, unique error messages and typos, a PDB pattern, a custom mutex, API hash constant tables, a string decryption stub. **To avoid:** library code (CRT, OpenSSL, zlib, Go runtime; separation in 6.3 is a prerequisite), a packer stub (catches the packer, not the family, and also triggers on legitimately packed software), only a URL or IP. | Rule lifetime and precision | yarGen (candidate strings with a goodware DB; **manual filtering is mandatory**), binlex, mkYARA, IDA `yara_fn`, YaraGhidra |
| Y-2 | Wildcards (`??`) and jumps (`[2-4]`) are used in opcode signatures; addresses and offsets are masked. | Resistance to recompilation | mkYARA, binlex |
| Y-3 | Condition structure: a file type check (`uint16(0) == 0x5A4D`), a `filesize` bound, `N of ($s*)`, modules (`pe`, `dotnet`, `elf`, `math.entropy`, `pe.imphash()`, `pe.signatures[i].serial`). Type-specific magic values are written in the on-disk byte order from 3.3.1 (e.g. for Mach-O 64, `uint32(0) == 0xFEEDFACF` is read little-endian; the byte sequence is `{ CF FA ED FE }`). | Performance (fast rejection) and precision | YARA / YARA-X |
| Y-4 | The rule tier is determined: **(a) family** (high precision, prod EDR/scanner), **(b) hunting** (broad; only for retrohunting and triage), **(c) technique/capability** (e.g. "LNK + whitespace padding + LOLBin"). The class is written in the meta. | Putting a hunting rule into prod drowns the SOC | — |
| Y-5 | Meta fields: `author`, `date`, `modified`, `description`, `reference`, `hash` (test samples), `tlp`, `score`/`confidence`, `mitre_attack`, `family`, `class` (family/hunting/technique), `version`, `license`. | Maintenance, sharing and automation | Neo23x0 YARA style guide |
| Y-6 | Versioning, deprecation and ownership are defined (Git + CI). | Prevents rule rot | GitHub Actions / GitLab CI |

### 10.3 Sigma (from a static finding to a behavioural rule)

| Static finding | Expected telemetry | Logsource |
|---|---|---|
| LNK argument | parent `explorer.exe` → `conhost.exe --headless` / `mshta.exe` / `powershell.exe` + a command line pattern | `process_creation` |
| MSI CustomAction | Child processes of `msiexec.exe` (script host, cmd, powershell) | `process_creation` |
| DLL side-loading | A signed host EXE loading an unsigned DLL from an unexpected directory | `image_load` |
| Persistence strings | Run key, Startup folder, service, scheduled task | `registry_set`, `file_event` |
| ClickFix | The `RunMRU` value + `explorer.exe` → `powershell`/`mshta` | `registry_set` + `process_creation` |
| `.library-ms` / `.url` NTLM | An SMB/WebDAV connection to an external IP | `network_connection` |
| AMSI/ETW patch, unhooking | `ntdll` reads, memory protection changes (EDR telemetry) | EDR analytics |

- [ ] **The invariant procedure was targeted;** the variable parts (file name, URL) were not. Example: the `-w hidden -ep bypass` + `iex` + `Net.WebClient` combination.
- [ ] **The `falsepositives` and `filter` fields were filled in** (SCCM/Intune/PDQ, administration scripts).
- [ ] **The `level`, `status` (experimental/test/stable), `tags` (`attack.tXXXX`, tactic) and `references` fields were filled in.**
- [ ] **It was converted to the backend and tested;** before prod it was run for 7-30 days in **audit/shadow mode**. [S] `sigma-cli`/pySigma, EVTX-ATTACK-SAMPLES, chainsaw, hayabusa.

### 10.4 Suricata / Snort (from static C2 findings)

- [ ] **The rule is based on the protocol structure extracted from the config or code** (the 6.9 CP-3 specification): URI pattern, fixed headers, User-Agent, header order, POST body structure, magic bytes, a custom TCP header, beacon size. *Why:* It catches the traffic even if the domain or IP changes.
- [ ] **Sticky buffers were used** (`http.uri`, `http.user_agent`, `http.header_names`, `tls.sni`, `ja3.hash`/`ja4.hash`, `dns.query`). `flow:established,to_server` and the right `fast_pattern` were chosen.
- [ ] **Metadata was used for TLS C2:** SNI, certificate fields (self-signed default values), JA3/JA4. JARM is a server-side scan, not an IDS rule.
- [ ] **Atomic IOCs were managed with `datasets` / `iprep`, not as rules.** *Why:* The rule set does not bloat and TTL management is easier.
- [ ] **Metadata was filled in:** `attack_target`, `mitre_technique_id`, `created_at`, `confidence`, `signature_severity`; `sid`/`rev` management.

### 10.5 Rule quality gate (QA)

- [ ] **Compilation and syntax were checked:** YARA-X `yr check` (the CLI binary is named `yr`; there is no `yara-x check` command), classic YARA compilation, `suricata -T`, `snort -T`, `sigma check`.
- [ ] **Positive test:** all known family samples, PCAPs or EVTXs match; the results were recorded.
- [ ] **Negative test:** zero matches on a goodware corpus (Windows system files, popular software, an NSRL subset, a clean traffic PCAP, clean logs). The FP rate was measured 90 days or 1 year back with VT Retrohunt.
- [ ] **Performance test:** no warnings about short atoms or slow regexes (`.*`). A `rule-perf` profile was produced for Suricata.
- [ ] **Which question the rule answers** (family / technique / hunting) is written in the meta.
- [ ] **The meta is complete:** ATT&CK tags, TLP, author, references and test hashes are present.
- [ ] **A peer review was done.**
- [ ] **The life cycle was defined** (review date, deprecation criterion).
- [ ] **The disclosure risk was assessed:** rules that reveal a targeted detection capability were kept at TLP:AMBER or more restrictive (OP-10).
- [ ] **Hit/FP metrics were tracked for the first 30 days** (feedback loop, 13.6).

---
## 11. Verdict, Risk Scoring and Confidence

### 11.1 Verdict categories

| Verdict | Definition | Minimum evidence standard |
|---|---|---|
| **Malicious** | Malicious intent and capability were proven. | **At least one** of the following is required: (a) a high-confidence family YARA rule or config match; (b) evidence of an explicit malicious capability (a decoded download + execute chain, a shellcode loader, ransomware logic, credential theft code); (c) a known malicious hash (several reliable vendors + a consistent family name); (d) an exploit structure (e.g. an Equation Editor OLE + shellcode); (e) an RMM package with an actor configuration. |
| **Suspicious** | There are strong suspicion signals, but a malicious capability could not be proven. | Several medium-level signals are required. Examples: packed + unsigned + low prevalence; an auto-exec macro exists but the payload could not be decoded; an extension mismatch + a LOLBin call. **Usually requires escalation.** |
| **PUA / Grayware** | Adware, bundlers, cracks/keygens, hacktools or an RMM tool installed outside organisation policy. | Legitimate but risky software. Context is decisive: who installed it and why. If there is an actor configuration, it is raised to Malicious. |
| **Likely Benign** | No malicious indicators were found and there are positive trust signals. | A valid signature (trusted, non-revoked publisher) + high prevalence + consistent metadata + no suspicious capability. **Always given with the note "within the scope of static analysis".** |
| **Inconclusive** | Static analysis fell short: a protector, encryption, missing context or no loader. | **Must** go to escalation, or context is gathered. The natural entry point to RE. |

### 11.2 Override rules (applied before the points)

- A known malicious hash (≥ 2 reliable sources, a consistent family name) → **Malicious**
- A decoded explicit download + execute or shellcode loader chain → **Malicious**
- A high-confidence family YARA match verified by the organisation → **Malicious**
- A LOLDrivers or vulnerable driver blocklist match → **Malicious** in a BYOVD context, otherwise at least **Suspicious-High**
- An RMM with an actor configuration → **Malicious**

### 11.3 Risk scoring model

> **Important:** The points below are **example values.** They must be calibrated with the organisation's own case history.
> **Computation:**
> 1. Each category is summed within itself with an **upper bound (cap)**. That way the same finding is not counted more than once; for example a capa capability and a YARA rule catching the same capability are not double-counted.
> 2. The category totals are combined and the result is clamped to 0-100.
> 3. Negative points apply only if no override rule was applied.

| Category (cap) | Signal | Example points |
|---|---|---|
| **Type / delivery** (at most +30) | Extension does not match content | +15 |
| | Double extension, RTLO or icon imitation | +15 |
| | An executable inside a delivery container (ISO/IMG/VHD/OneNote/LNK/encrypted archive) | +15 |
| | E-mail attachment + external sender + SPF/DKIM/DMARC failed | +10 |
| **Structure** (at most +30) | A known packer/crypter/protector | +10 (UPX: +5) |
| | A high-entropy resource/overlay + a small stub | +15 |
| | RWX section, EP in an abnormal section, a raw=0 section | +10 |
| | A minimal import set | +10 |
| | Timestamp anomaly or fake VersionInfo (unsigned "Microsoft") | +10 |
| **Content / capability** (at most +50) | Auto-exec macro, XLM, DDE, remote template, OLE Package, MSC GrimResource, UNC/WebDAV target | +20 |
| | Multi-layer obfuscated script | +15 |
| | Download cradle or LOLBin chain | +20 |
| | Injection API set or shellcode indicators (capa + manual verification) | +20 |
| | Persistence mechanism | +10 |
| | Anti-analysis techniques | +10 |
| | Crypto + file enumeration + shadow copy deletion | +25 |
| | Targeting of credentials or browser data | +20 |
| | YARA match: **family/core rule** (YARA-Forge core or verified) | +20 |
| | YARA match: **hunting/experimental** rule | +5 |
| **Signature** (between −20 and +20) | Unsigned executable | +5 |
| | Invalid/broken signature or revoked certificate | +20 |
| | Valid signature, trusted and widespread publisher | −20 |
| | Valid signature, unknown or new publisher | 0 |
| **TI** (between −20 and +30) | New, low prevalence, 0 detections | +5 |
| | A few generic detections (< 5, no family name) | +10 |
| | Network IOCs on known malicious infrastructure (URLhaus/ThreatFox) | +25 |
| | Clustering signal (imphash/TypeLib GUID) match: **not counted for .NET, Go or packed samples**; for open-source RATs +5 only as a family signal | 0 / +5 |
| | High prevalence + known for a long time + clean | −20 |
| **Context** (between −15 and +15) | Seen on several hosts in the organisation or linked to an EDR alert | +10 |
| | A known business application deployed by IT | −15 |

| Score | Level | Default action |
|---|---|---|
| 0-19 | Low | Likely Benign; the ticket is closed with a rationale |
| 20-44 | Medium | Suspicious; context is gathered, sandbox if needed |
| 45-69 | High | Suspicious-High; escalation + a thorough hunt + temporary blocking is considered |
| 70-100 | Critical | Malicious; IR procedure, containment, IOC blocking, hunt |

### 11.4 Confidence

Every verdict gets one of the **High / Moderate / Low** confidence levels from Section 8.4. A short criterion for the verdict:

- **High:** There is direct evidence (a decoded payload, a config, a verified rule).
- **Moderate:** There are several consistent but indirect signals.
- **Low:** Visibility is limited (packed, missing child, no context).

> **Example wording:** "Verdict: Malicious (Confidence: High). AgentTesla family; SMTP exfil credentials were found in the decoded .NET config (`static-config`)."

---

## 12. Escalation Triggers and Two-Way Handover Packages

### 12.1 Triggers

**→ L3 RE (technical triggers):**
- [ ] Custom string encryption that FLOSS cannot resolve
- [ ] The capa output staying empty or weak because of API hashing
- [ ] Traces of control-flow flattening, opaque predicates or VM-based obfuscation
- [ ] The config extractor not working (a new variant) or a new/unknown family
- [ ] VBA stomping where the P-code and source do not match and `pcode2code` cannot resolve it
- [ ] Native `.so` decryption inside an APK
- [ ] Nuitka, NativeAOT, PyArmor or Go garble
- [ ] Key derivation that cannot be resolved statically or is **machine-bound** (CR-5)
- [ ] A custom C2 protocol (a protocol specification is needed for a NIDS signature)
- [ ] A kernel driver, rootkit or bootkit
- [ ] Assessing the possibility of decryption for ransomware (looking for crypto implementation bugs)
- [ ] A suspected targeted attack or APT (a full capability map is needed)
- [ ] A unique code sequence is needed for detection engineering

**→ Dynamic analysis:**
- [ ] There is a protector/crypter and the static unpacking ladder (6.1 U1-U6) failed
- [ ] A multi-stage loader; the second stage is downloaded remotely and is not in passive sources
- [ ] The obfuscation cannot be resolved statically within the SLA
- [ ] The verdict is Suspicious or Inconclusive and the business impact is high (VIP, critical server, wide spread)
- [ ] Behavioural IOCs are needed (dropped files, registry, network traffic, mutexes)
- [ ] There is a suspected exploit; verification with a vulnerable application version is needed
- [ ] The hour-4 go/no-go point in RE was passed for a virtualiser
- [ ] The RE time-box ran out

**→ CTI track:** the triggers in Section 10.1 or a need for campaign clustering.

### 12.2 Triage/L2 → RE handover package (RE's acceptance check)

- [ ] **Artifact tree:** all hashes and parent-child relationships; for each node the **extraction method** (tool + version + command; e.g. `upx -d` failed)
- [ ] An encrypted sample archive (`infected`) and the repository location
- [ ] **Location information:** the RVA and file offset of points of interest, section name, resource type/name/language ID, overlay offset, OLE stream path
- [ ] **Raw tool outputs in machine-readable form:** capa JSON (with the address list), FLOSS JSON, DIE JSON, YARA match offsets
- [ ] **Methods tried that failed:** XOR keys tried, decompilers that did not work, functions FLOSS could not resolve
- [ ] **A statement of the analysis boundary:** which steps were [S] and which were [E]
- [ ] **Context:** the path where the sample was found, the parent process, the command line, files next to it (a side-loading set, `.dat`/config files). The key to an encrypted blob is often in a sibling file.
- [ ] **A family hypothesis and its confidence level**
- [ ] **Preliminary anti-analysis findings**
- [ ] **Specific questions** (e.g. "Where is the decryption key for this resource?", "What is the C2 protocol?")
- [ ] **Goal and time-box:** family identification / config-IOC / full capability map / signature writing; urgency and business impact

If the package is incomplete, RE asks for the missing items before starting work.

### 12.3 RE → Dynamic analysis handover package

- [ ] The anti-analysis table and **bypass notes** (6.5): language/locale, uptime, user interaction, run time, MAC/hardware profile, expected sandbox checks
- [ ] Trigger conditions: date/kill switch, command line argument, a required sibling file, an environment variable, a domain-join requirement
- [ ] Expected behaviour hypothesis: dropped file paths, persistence, C2 endpoints (for simulation in line with OP-3)
- [ ] The point at which a memory dump is wanted (e.g. "the `0x...` region after `VirtualProtect` RX")
- [ ] **A specific question** (e.g. "the config decrypted with the MachineGuid value from which the machine-bound key is derived")
- [ ] OPSEC constraints: network simulation (INetSim/FakeNet), blocking egress to the real C2

### 12.4 RE → CTI / SOC return package

- [ ] The IDB/GZF/BNDB and a list of named functions
- [ ] **Protocol specification:** fields, encryption, magic, length, beacon size, URI/UA/header order
- [ ] **Extractor script + test hashes** + a sample MACO JSON output
- [ ] **YARA candidates:** opcode/byte sequence + description + confirmation that "this is not library code"
- [ ] A capability list labelled with evidence kinds and an ATT&CK/MBC mapping (at procedure level)
- [ ] An IOC list labelled with evidence kinds and roles
- [ ] Clustering pivots: public key fingerprint, campaign/affiliate ID, watermark (together with the result of the shared/leaked check)
- [ ] A variant diff summary (family evolution)
- [ ] An uncertainty statement and open questions

---

## 13. Reporting Templates, TLP 2.0, STIX 2.1 / MISP

### 13.1 Outputs by audience

| Audience | Format | Content | Length |
|---|---|---|---|
| **SOC / IR (tactical)** | Technical bulletin + machine-readable attachments (CSV/JSON/STIX/MISP) | A 3-5 line summary, an action list (block/search/isolate), an IOC table (type, value, role, confidence, TTL), rules, hunting queries (KQL/SPL/EQL), expected FPs | 1-3 pages + attachments |
| **Management / CISO (strategic)** | BLUF briefing | What happened, are we affected, business risk, measures taken, matters requiring decisions, confidence level. Technical jargon kept to a minimum; ATT&CK either not at all or only at tactic level. | 1 page |
| **CTI / Threat Research (operational)** | Detailed analysis report | Full analysis of the chain, ATT&CK Navigator layer, config, clustering graph, ACH, intelligence gaps | 5-30 pages |
| **External sharing (ISAC/CERT)** | MISP event / STIX 2.1 bundle + a short report | Sanitised IOCs/TTPs, rules, TLP | — |
| **Detection engineering** | Rule PR + test evidence | Rule, test set, FP analysis, coverage impact | — |

### 13.2 Unified report template (a single template; sections are chosen per audience)

Abbreviations in the section column: **S** = SOC, **M** = Management, **C** = CTI.

````markdown
# Malware Analysis Report: <Case ID> / <Report ID> v<x>
TLP: <CLEAR|GREEN|AMBER|AMBER+STRICT|RED>   PAP: <CLEAR|GREEN|AMBER|RED>
Author: <>   Peer reviewer: <>   Date (UTC): <>

## 1. BLUF / Key Judgments                                  [S M C]
- Verdict: <Malicious|Suspicious|PUA|Likely Benign|Inconclusive> (Confidence: <High|Moderate|Low>)
- Risk score: <0-100> (<Low|Medium|High|Critical>), calibrated model version: <>
- Family / class: <e.g. AgentTesla / Infostealer> | Unknown
- Impact: <what it does, whom it affects, how many hosts>
- Recommended action: <block, isolate, hunt, close>
- Estimative language + confidence for every judgement (ICD 203; Admiralty, e.g. B2)

## 2. Case information                                      [S C]
| Field | Value |
|---|---|
| Ticket / Case | |
| Source (host, user, path, Message-ID, MOTW/ReferrerUrl) | |
| Collection method and chain of custody reference | |

## 3. Scope and method                                      [S C]
- Static [S] steps: <>
- Emulation [E] steps (findings labelled `emulated`): <>
- Dynamic [D]: <done/not done, reference>
- Components not analysed and why: <>
- Tool versions: analysis_env.txt attachment

## 4. Sample identity                                        [S C]
| Field | Value |
|---|---|
| Original file name (defanged) | |
| Size / real type (magic, DIE) / claimed extension (mismatch?) | |
| MD5 / SHA1 / SHA256 | |
| ssdeep / TLSH / imphash / Rich / authentihash / .NET GUID / gimphash | |
| Signature (signer, serial, validity, revocation) | |
| Entropy (global / regional) | |

## 5. Artifact tree (delivery chain)                        [S C]
```
<sha256> email.eml
 └── <sha256> invoice.zip (encrypted, password: ...)  [7z 24.x]
      └── <sha256> invoice.iso                          [7z x]
           ├── <sha256> Invoice.lnk  → conhost --headless mshta hxxps://...
           └── <sha256> data.dll (hidden) → loader  [layer 3: XOR 0x5A @0x1A400]
```

## 6. Technical findings                                    [C, S summary]
### 6.1 Static properties (structure, packer, imports/exports, resources, overlay)
### 6.2 Deobfuscation / unpacking steps (per layer; tool/recipe; S/E)
### 6.3 Capabilities (table: capability | evidence kind | location | ATT&CK | MBC)
### 6.4 Configuration (fields; extractor name/version; MACO JSON attachment)
### 6.5 Anti-analysis table (technique | location | trigger | bypass note)
### 6.6 Crypto / key table (algorithm | mode | key source | machine-bound?)
### 6.7 YARA/capa matches (rule, source, class, matching string/offset)
### 6.8 Threat intel results (source, date, finding)

## 7. MITRE ATT&CK mapping                                  [S C]
| Tactic | Technique ID | Technique | Procedure | Evidence kind |
|---|---|---|---|---|
(Navigator layer JSON attachment)

## 8. IOCs (defanged; machine-readable attachment separate) [S C]
| Type | Value | Role | Source kind | Confidence | valid_until | to_ids |
|---|---|---|---|---|---|---|

## 9. Clustering and attribution                           [C]
- Pivots and the number of independent signals; cluster name (CLUSTER-YYYY-NNN)
- Attribution level (family/cluster/actor/sponsor), ACH summary, false flag check, confidence

## 10. Detection and hunting                               [S C]
- YARA / Sigma / Suricata (class, QA summary, TLP); hunting queries
- Block list (EDR, proxy, DNS RPZ, mail gateway, Suricata dataset)

## 11. Preventive control recommendations                  [S M]
- Disable ISO/VHD auto-mount via GPO; associate .js/.vbs/.hta/.wsf with Notepad
- ASR rules; a current archiver that preserves MOTW; WDAC/AppLocker
- PowerShell CLM + ScriptBlock logging; macro policies; quarantining SVG/HTML attachments at the gateway
- Restricting outbound SMB/WebDAV (NTLM leakage); the vulnerable driver blocklist

## 12. Limitations, open questions, intelligence gaps       [S C]

## 13. Escalation status                                    [S]
- RE: Needed/Not needed, rationale | Dynamic: Needed/Not needed, rationale | CTI track: triggered?

## 14. Attachments
- analysis_env.txt, commands, CyberChef recipes, extractor scripts, raw outputs (capa/FLOSS/DIE JSON), CoC record
````

### 13.3 TLP 2.0 and PAP

| Label | Sharing scope | Typical use |
|---|---|---|
| **TLP:RED** | Named recipients only | Active IR, targeted sample details, victim identity |
| **TLP:AMBER+STRICT** | The recipient organisation only | Sensitive internal analysis |
| **TLP:AMBER** | The recipient organisation + its clients who need to know | Targeted detection rules, in-sector sharing |
| **TLP:GREEN** | The community (sector/ISAC), not public | IOCs, general rules |
| **TLP:CLEAR** | Unrestricted | Public blogs, general YARA rules |

- TLP can be applied separately at the report, IOC and rule level. On a conflict **the most restrictive one** applies. The TLP of the sample file may differ from the TLP of the report.
- **PAP** (Permissible Actions Protocol) states what the recipient may do with the IOCs (e.g. PAP:AMBER = passive lookups only, no active scanning). Marked in MISP with the `PAP:` taxonomy.

### 13.4 Pre-sharing checklist

- [ ] TLP and PAP were set.
- [ ] Victim information was removed: e-mail addresses, internal hostnames, internal IPs, customer names, URL tokens.
- [ ] The FP filter was applied (MISP warninglists active).
- [ ] Every IOC has its context, role, source kind and confidence level. "Bare IOCs" are not shared.
- [ ] `valid_until` and decay were set.
- [ ] The necessary approvals were obtained (IR lead, legal); during active IR the timing was coordinated (OP-9).

### 13.5 MISP and STIX 2.1 mapping

**MISP:**

| Item | Recommendation |
|---|---|
| Event | One event per case. A short `info`; `threat_level`, `analysis` (Initial/Ongoing/Completed), `distribution` (Your org / Community / Connected / All / Sharing group) |
| Objects | Objects are preferred over attributes: `file`, `pe` + `pe-section`, `x509`, `email`, `url`, `domain-ip`, `lnk`, `elf`, `macho`, `android-app`, `malware-config` |
| Relationship | `contains`, `drops`, `downloads`, `communicates-with`, `included-in`; mirrors the artifact tree |
| Tag / Galaxy | `tlp:*`, `PAP:*`, `misp-galaxy:mitre-attack-pattern`, `misp-galaxy:malpedia`, `estimative-language`, `admiralty-scale`, `workflow:state` |
| `to_ids` | `true` only for high-confidence, actionable IOCs. `false` for `connectivity-check`, `decoy` and FP-prone IOCs |
| Sighting | Added for IOCs seen in the internal environment (prevalence) |
| Sample file | Only if the sharing group is appropriate, as a `malware-sample` (an automatic `infected` ZIP) |

**STIX 2.1:**

| Object | Use |
|---|---|
| `indicator` | Example patterns: `[file:hashes.'SHA-256' = '...']`, `[domain-name:value = '...']`, `[url:value = '...']`. Fields: `pattern_type: stix`, `valid_from`/`valid_until`, `indicator_types`, `confidence` |
| `malware` | `is_family`, `malware_types`, `capabilities` |
| `file`, `domain-name`, `ipv4-addr`, `url`, `network-traffic` (SCO) | Observations |
| `attack-pattern` | ATT&CK T-ID (`external_references`) |
| `relationship` | `indicates`, `uses`, `communicates-with`, `drops`. The **procedure text** (command line pattern) and the evidence kind are written to the `description` field of the `malware --uses--> attack-pattern` relationship |
| `report` | References all objects |
| `marking-definition` | TLP 2.0 (`object_marking_refs`) |
| `identity` | The sharing organisation (`created_by_ref`) |
| Transport and validation | TAXII 2.1, `stix2-validator`, `misp-stix`; the platforms are MISP and OpenCTI |

### 13.6 Feedback loop

- [ ] Hit and FP metrics were tracked during the rules' first 30 days in prod.
- [ ] Whether new variants are caught was checked with retrohunt and livehunt.
- [ ] Consumer feedback was collected (SOC: "was it actionable?").
- [ ] The knowledge base was updated: family wiki, extractor, rule repository, MISP galaxy.
- [ ] A collection requirement was opened for intelligence gaps.
- [ ] The trend table in Section 9 was updated quarterly; the risk scoring model was calibrated.

---

## 14. Appendices

### 14.1 One-page quick triage checklist (L1)

- [ ] The sample was extracted from an encrypted archive in an isolated VM; it was not opened or previewed on the host
- [ ] MD5 / SHA1 / SHA256 / ssdeep / TLSH (+ type-specific hashes) were taken; a CoC record was opened
- [ ] MOTW / quarantine xattr / source URL were recorded; targeting and TLP were determined
- [ ] The real type was determined (magic + `file -k` + TrID/Magika + DIE); extension consistency and polyglot/overlay were checked
- [ ] Entropy (global + regional) was examined; if over 100 MB, it was debloated
- [ ] **Internal telemetry** (EDR/SIEM) was queried, then external TI was queried **with the hash only** (no upload)
- [ ] Strings (ASCII + UTF-16LE) + FLOSS
- [ ] YARA (internal + community) + capa (JSON stored)
- [ ] The signature and certificate were verified (revocation, appended data, side-loading context)
- [ ] A quick type-specific tool was run:

  | Type | Tool |
  |---|---|
  | PE | DIE, PEStudio |
  | .NET | dnSpyEx |
  | Office | `oleid`/`olevba` |
  | PDF | `pdfid` |
  | RTF | `rtfobj` |
  | LNK | LnkParse3 |
  | OneNote | `onedump` |
  | Archive / ISO | `7z l -slt` |
  | MSI | `msidump` |
  | Script | CyberChef |
  | HTML / SVG | text editor |
  | EML | `emldump` |
  | APK | APKiD / jadx |
  | Blob | binwalk / xorsearch |

- [ ] Child artifacts were listed and fed into the 2.2 loop
- [ ] IOCs were extracted, assigned roles, filtered with the warninglists and defanged
- [ ] The risk score (capped) + verdict + confidence were determined
- [ ] The escalation decision was made with a rationale (RE / dynamic / CTI / close)
- [ ] The report was written; a peer review was done for High/Critical cases
- [ ] The VM was reverted to the snapshot

### 14.2 Suspicious API sets (single reference)

| Category | APIs |
|---|---|
| Memory / execution | `VirtualAlloc(Ex)`, `VirtualProtect(Ex)`, `NtAllocateVirtualMemory`, `NtProtectVirtualMemory`, `RtlMoveMemory`, `CreateThread`, `NtCreateThreadEx`, callback abuse (`EnumSystemLocalesA`, `EnumWindows`, `CreateThreadpoolWait`, `CertEnumSystemStore`) |
| Injection | `OpenProcess`, `WriteProcessMemory`, `CreateRemoteThread`, `QueueUserAPC`, `NtQueueApcThread`, `SetThreadContext`, `NtUnmapViewOfSection`, `NtMapViewOfSection`, `NtCreateSection` |
| Dynamic resolution | `LoadLibrary*`, `GetProcAddress`, `LdrLoadDll`, `LdrGetProcedureAddress`, `GetModuleHandle*` |
| Network | `InternetOpen*`, `InternetOpenUrl*`, `HttpSendRequest*`, `WinHttp*`, `WSAStartup`, `connect`, `send`/`recv`, `DnsQuery_*`, `URLDownloadToFile*` |
| Crypto / compression | `Crypt*`, `BCrypt*`, `CryptUnprotectData`, `RtlDecompressBuffer` |
| Persistence | `RegSetValueEx*`, `RegCreateKeyEx*`, `CreateService*`, `ChangeServiceConfig*`, `CoCreateInstance` (ITaskService) |
| Discovery / anti-analysis | `IsDebuggerPresent`, `CheckRemoteDebuggerPresent`, `NtQueryInformationProcess`, `NtSetInformationThread`, `GetTickCount`, `QueryPerformanceCounter`, `CreateToolhelp32Snapshot`, `Process32First/Next`, `GetSystemInfo`, `GlobalMemoryStatusEx`, `GetUserDefaultUILanguage`, `GetKeyboardLayoutList` |
| Collection | `GetAsyncKeyState`, `SetWindowsHookEx*`, `GetClipboardData`, `BitBlt`, `GetDC`, `MiniDumpWriteDump` |
| Defense evasion | `AmsiScanBuffer` / `EtwEventWrite` references, `SetProcessMitigationPolicy`, `UpdateProcThreadAttribute` (PPID spoofing) |
| Kernel (driver) | `MmMapIoSpace`, `ZwTerminateProcess`, `ObRegisterCallbacks`, `PsSetCreateProcessNotifyRoutine`, `IoCreateDevice`, `IoCreateSymbolicLink` |
| Linux | `ptrace`, `process_vm_writev`, `memfd_create`, `dlsym(RTLD_NEXT)`, `init_module`, `register_kprobe` |

### 14.3 Tool matrix (single inventory)

The S/E/D column uses the labels from Section 0.3. Platform: W = Windows, L = Linux, M = macOS, X = cross-platform.

| Tool | Purpose | S/E/D | Platform | Note |
|---|---|---|---|---|
| FLARE-VM / REMnux / Tsurugi | Analysis environment | — | W / L / L | |
| INetSim / FakeNet-NG | Fake network services | — | L / W | |
| `sha256sum`, `rhash`, HashMyFiles, `Get-FileHash` | Hashing | S | X / W | |
| `ssdeep`, `tlsh`, `telfhash`, gimphash | Fuzzy / clustering hashes | S | X | |
| `file`, TrID, Magika, Detect It Easy | Type / compiler / packer detection | S | X | |
| `binwalk`, `unblob`, `polyfile`, `foremost`, `bulk_extractor` | Embedded structures, carving, polyglots | S | L / X | |
| HxD, ImHex, 010 Editor | Hex inspection | S | W / X | |
| `strings`, FLOSS, StringSifter | String extraction | S (FLOSS decoded: E) | X | |
| CyberChef, Binary Refinery, `base64dump.py`, XORSearch, `xortool` | Decoding / deobfuscation | S | X | bbcrack/balbuzard are legacy (Py2) |
| YARA, YARA-X (`yr`), YARA-Forge, signature-base | Rule scanning | S | X | |
| capa (+ capa explorer) | Capability / ATT&CK / MBC | S | X | |
| ClamAV | Second opinion | S | X | |
| PEStudio, PE-bear, CFF Explorer, `pefile`, LIEF, Manalyze, Resource Hacker, `wrestool` | PE structure | S | W / X | |
| `sigcheck`, `osslsigncode`, `signify`, `signtool` | Authenticode | S | W / X | |
| `upx`, `debloat` | Unpacking / trimming | S | X | |
| dnSpyEx, ILSpy, dotPeek, de4dot(-cex), NETReactorSlayer, `dnfile`, `monodis`, `sfextract` | .NET | S | W / X | |
| GoReSym, redress, GoStringUngarbler | Go | S (GoStringUngarbler: E) | X | |
| IDR, DeDe | Delphi | S | W | |
| VB Decompiler, P32Dasm | VB6 | S | W | |
| AutoIt-Ripper / Exe2Aut | AutoIt | S / **D** | X / W | Exe2Aut runs the sample |
| `pyinstxtractor-ng`, pycdc, pylingual, uncompyle6 (≤3.8), decompyle3 (3.7-3.8), `xdis`/`pydisasm`, `unpy2exe` | Python | S | X | pylingual web service = upload |
| `@electron/asar`, View8, `pkg-unpacker`, webcrack, synchrony, de4js | Electron / Node / JS | S | X | asar must be installed offline |
| 7-Zip (current + 9.34-15.05 for NSIS), `innoextract`, `innounp`, IFPSTools, UniExtract2 | Installers | S | X / W | The old 7-Zip is installed in isolation |
| msitools (`msiinfo`/`msidump`/`msiextract`), `lessmsi`, Orca | MSI | S | L / W | |
| `readelf`, `objdump`, `nm`, `pyelftools`, `rabin2` | ELF | S | L | `ldd` is not used |
| `otool`, `lipo`, `jtool2`, `ipsw`, MachOView, `codesign`, `rcodesign`, `class-dump` | Mach-O | S | M / X | |
| `pkgutil`, `xar`, `hdiutil`, `apfs-fuse`, `dmg2img` | macOS packages | S | M / L | |
| `osadecompile`, applescript-disassembler, aevt_decompile | AppleScript | S | M / X | A second chain for run-only |
| oletools (`oleid`, `olevba`, `oleobj`, `rtfobj`, `msodde`, `mraptor`, `olemeta`), `oledump.py`, `zipdump.py`, `rtfdump.py`, `pcodedmp`, `pcode2code`, `msoffcrypto-tool` | Office / RTF | S | X | |
| XLMMacroDeobfuscator, ViperMonkey | Office emulation | **E** | X | ViperMonkey is unmaintained |
| `pdfid.py`, `pdf-parser.py`, peepdf-3, `qpdf`, `mutool`, `pdfdetach`, `pdfimages` | PDF | S | X | The original peepdf is unmaintained |
| `onedump.py`, pyOneNote, one-extract | OneNote | S | X | |
| LnkParse3, LECmd, `lnkinfo` | LNK | S | X / W | |
| `isoinfo`, `xorriso`, `guestfish`, `qemu-nbd`, `cabextract`, `unrar` | Disk images / archives | S | L | |
| PSDecode, PowerDecode | PowerShell | **E** | W / X | |
| PowerShell AST parser, Revoke-Obfuscation | PowerShell | S | X | PSScriptAnalyzer is a lint tool |
| `decode-vbe.py`, `batch_deobfuscator`, `js-beautify` | VBE / JSE / BAT / JS | S | X | |
| box-js, SpiderMonkey | JS | **E** | X | Executes the script |
| jadx, CFR, Procyon, Vineflower, Recaf, JD-GUI, `javap`, java-deobfuscator, Threadtear | Java | S | X | |
| apktool, androguard, APKiD, `aapt2`, `apksigner`, MobSF (static), Quark-Engine / `simplify` | Android | S / E (simplify) | X | |
| `emldump.py`, `extract_msg`, `mail-parser`, `ripmime`, `tnef` | E-mail | S | X | |
| `exiftool`, `zsteg`, `stegseek`, `pngcheck`, `zbarimg` | Images / stego / QR | S | X | |
| binwalk, unblob, EMBA, FACT, `cpu_rec`, `rbasefind`, UEFITool, efiXplorer, CHIPSEC (dump) | Firmware / UEFI | S | X | |
| IDA Pro (+Hex-Rays, FLIRT, Lumina), Ghidra (+FIDB, BSim), Binary Ninja (+WARP), radare2 / rizin + Cutter (rz-ghidra) | Disassembler / decompiler | S | X | OP-6: Lumina, VT plugins and the symbol server |
| BinDiff, Diaphora, Ghidra Version Tracking | Diffing | S | X | |
| HashDB, `shellcode_hashes`, findcrypt-yara, signsrch | API hash / crypto recognition | S | X | |
| D-810, HexRaysDeob, SiMBA, GAMBA, Miasm, Triton, angr, VTIL | Deobfuscation | S (symbolic) | X | |
| Speakeasy, Qiling, Unicorn, unipacker, flare-emu, Dumpulator, `scdbg` | Emulation | **E** | X / W | Network off |
| VMPAttack, NoVmp | Virtualiser research | S / E | W | Version-dependent, limited maintenance |
| `1768.py`, CobaltStrikeParser, `dissect.cobaltstrike`, `donut-decryptor` | Framework config | S | X | |
| CAPEv2 parsers, MWCP, MACO, configextractor-py, malduck, RATDecoders | Config extractors | S | X | |
| yarGen, mkYARA, binlex, YaraGhidra | YARA generation | S | X | |
| sigma-cli / pySigma, chainsaw, hayabusa | Sigma | S | X | |
| Suricata, Dalton, Zeek (+JA4) | NIDS | S | L | |
| `iocextract`, `ioc-finder`, `ioc-fanger`, MISP warninglists | IOC | S | X | |
| VirusTotal, MalwareBazaar, ThreatFox, URLhaus, Hybrid Analysis, Triage, OTX, urlscan.io, Malpedia, AbuseIPDB | TI (passive lookup) | — | Web | OP-1/OP-5 |
| LOLBAS, GTFOBins, LOOBins, LOLDrivers, HijackLibs, MalAPI.io | Reference lists | — | Web | |
| Validin, Censys, Shodan, FOFA, crt.sh, CIRCL pDNS | Infrastructure pivoting | — | Web | OP-3 |
| MISP (PyMISP), OpenCTI, `misp-stix`, `stix2-validator`, TAXII, ATT&CK Navigator, DeTT&CT, Maltego | Sharing / CTI | — | X | |
| Assemblyline 4, Strelka, Karton, IntelOwl, MWDB | Automation / pipeline | S/E | L | |

### 14.4 Common mistakes

1. **Choosing tools by extension.** Example: scanning an RTF with a `.doc` extension with `olevba` and calling it "clean".
2. **Looking only at ASCII strings** and missing UTF-16LE strings.
3. **Not analysing child artifacts.** Example: opening the ZIP but not looking at the arguments of the LNK inside it.
4. **Interpreting a VT 0/70 result as "clean".**
5. **Uploading a targeted sample to a public sandbox**, or leaving web services such as pylingual or Lumina push on.
6. **Opening a phishing URL in a browser** or resolving the C2 through the corporate DNS.
7. **Running `ldd` on an unknown ELF.** Use `readelf -d` instead.
8. **Thinking a valid signature means "clean"** and not seeing the side-loading context.
9. **Sharing IOCs without applying the FP filter.** Example: getting `schemas.microsoft.com` blocked, blocking a connectivity-check domain.
10. **Reporting an emulation finding as "static".**
11. **Mapping capa output to ATT&CK without verifying it.** Library code and dead code produce wrong capabilities.
12. **Treating an imphash or TypeLib GUID match as actor evidence.** This is especially misleading for .NET, Go, packed samples and open-source RATs.
13. **Using a Cobalt Strike watermark on its own for attribution.**
14. **Concluding "no script" because the current 7-Zip does not extract the NSIS script.**
15. **Running uncompyle6 on a Python 3.9+ `.pyc` and trusting the faulty output.**
16. **Searching for magic bytes in numeric constant order.** Example: searching for Mach-O as `FE ED FA CF`; on disk it appears as `CF FA ED FE`.
17. **Mapping PE compile timestamp manipulation to T1070.006.**
18. **Hiding uncertainty in the report.** Limitations and confidence must be written explicitly.

### 14.5 Items to verify (with a primary source before publishing)

| # | Item | Status | Recommended source |
|---|---|---|---|
| V1 | OneNote `guidFileType` `{7B5C52E4-D88C-4DA7-AEB1-5378D02996D3}` / byte sequence | **Verified** (2026-10-29). MS-ONESTORE 2.3.1 gives this value for `.one`. The on-disk byte sequence matches the little-endian serialisation of the GUID. | [MS-ONESTORE] Header |
| V2 | OneNote `FileDataStoreObject` GUID byte sequence (`E7 16 E3 BD …`) | **Verified.** `guidHeader` = `{BDE316E7-2665-4511-A4C4-8D4D0B7A9EAC}`, whose on-disk form is `E7 16 E3 BD 65 26 11 45 A4 C4 8D 4D 0B 7A 9E AC`. `guidFooter` = `{71FBA722-0F79-4A0B-BB13-899256426B24}`. | [MS-ONESTORE] 2.6.13 |
| V3 | MSI CustomAction type codes and flag bits (37/38/51, 0x400, 0x800) | **Verified.** The base types 1/2/5/6/18/34/37/38/50/51 match the definitions on Microsoft Learn. Flags: `0x40` Continue, `0x80` Async, `0x400` InScript, `0x800` NoImpersonate. 3072 (`0x0C00`) = InScript + NoImpersonate, "system context"; therefore 3078 = 6 + 3072 is correct. | Microsoft Learn: Summary List of All Custom Action Types; Custom Action In-Script Execution Options; Return Processing Options |
| V4 | DEX version 041 | **Corrected.** According to AOSP, version 041 is **experimental in Android 16** (a container format test) and must not be used in production code. The phrase "Android 15+" was wrong. 040 = Android 10. | AOSP "Dalvik Executable format" |
| V5 | The Hyper-V `00:15:5D` and QEMU `52:54:00` OUI values | **Verified** (secondary sources). Hyper-V default dynamic MACs use Microsoft's `00:15:5D` OUI. The QEMU/KVM default prefix is `52:54:00`; this is a locally administered address, not an IEEE OUI registration. The IEEE registry was not queried separately. | Microsoft Learn archive blog (Hyper-V MAC allocation), macaddress.io |
| V6 | VelvetSweatshop being specific to Excel | **Verified.** A default key embedded in Excel's code; Excel opens the file without asking for a password. The sources do not document this behaviour for Word and PowerPoint. | VMware TAU (2020), SANS ISC (Didier Stevens, 2018) |
| V7 | CVE-2022-41091 (ISO MOTW), November 2022 | **Verified.** Patched in the November 2022 Patch Tuesday as a zero-day exploited ITW. | Help Net Security (8.11.2022), CIRCL |
| V8 | The 7-Zip `[NSIS].nsi` extraction range (9.34-15.05) | **Verified.** Script extraction was added in 9.34 (June 2014) and removed in 15.06; the last supporting version is 15.05. | NSIS Wiki "Can I decompile an existing installer?" |
| V9 | The name of the Speakeasy memory dump flag | **The flag was not written into the document**; a general phrase was used | `speakeasy -h` |
| V10 | CVE-2025-9491 fix status | **Verified, text updated.** Microsoft did not officially treat it as a vulnerability (ADV25258226). A silent mitigation came with the November 2025 Patch Tuesday: the Properties window now shows the whole Target (detected by 0patch; The Register / THN, December 2025). The mitigation concerns the display only. | The Register (4.12.2025), The Hacker News (Dec 2025), Petri, 0patch blog |
| V10b | New additions: `koly` (DMG, 512 bytes from the end), `FasdUAS` (`.scpt`), `.scf` `[Shell]`/`IconFile` UNC NTLM, CRX `Cr24`, npm lifecycle hooks (`preinstall`/`install`/`postinstall`/`prepare`), PyPI `.pth` `import` lines | **Verified** (2026-10-29). A PEP 829 note was added to the `.pth` item. | The udif format documentation, `.scpt` signature sources, Chromium `crx_file.h`, Splunk npm guide, PEP 829, pentestlab (SCF) |
| V10c | ATT&CK ID-name consistency | **Verified.** A manual sample checked on attack.mitre.org, more than 60 IDs in total. Limited to a random sample; not every ID in the document was checked one by one. T1134.004 Parent PID Spoofing, T1137.006 Office Application Startup: Add-ins (explicitly lists WLL/XLL, does not list XLAM), T1608.006 SEO Poisoning, T1090.004 Domain Fronting, T1204.004 Malicious Copy and Paste (18.03.2025). T1574.002 was revoked in v17 and moved under T1574.001 "DLL"; the document reflects this correctly. The name of T1176 is "Software Extensions" (sub-techniques .001 Browser, .002 IDE). The names of the T1027 sub-techniques (.001-.013), T1036.001/.002/.005/.007/.008, T1553.001/.002/.005, T1218.001/.002/.005/.007/.010/.011/.014, T1497.001-.003, T1543.001-.004, T1546.003/.015/.016, T1574.001/.004/.006, T1564.001/.003, T1588.003/.005, T1542.001/.003, T1056.001-.003, T1601/.001, T1559.002, T1127.001, T1585.002, T1586.002, T1505.003, T1078.001, T1561, T1070.003/.006, T1187, T1221, T1620, T1001.002, T1098.004, T1518.001, T1547.006/.015, T1557 and Mobile T1453/T1655/T1407/T1406/T1437/T1481/T1636/T1417/T1417.002 are consistent. **Correction:** T1027.017 (SVG Smuggling) was added for SVG. The T1614.001 page could not be reached. | attack.mitre.org technique pages, ATT&CK v17 Updates (April 2025) |
| V10d | Mermaid diagram (2.3) syntax | **Verified.** Compiled to SVG without errors with `mmdc` (mermaid-cli); no "Syntax error" in the output. | Local mermaid-cli build |
| V11 | A PDB search modifier in VT Intelligence | `pdb:` was not assumed; content search was recommended | VT Intelligence documentation |
| V12 | The ITW claim about CVE-2025-11001/11002 (7-Zip symlinks) | **Not included in the document** | NVD, 7-Zip, vendor reports |
| V13 | Go pclntab magics, the PyInstaller cookie, Delphi `0x2A425E19`, NSIS `EF BE AD DE`, Inno `rDlPtS`, `NODE_SEA_BLOB`, CS XOR `0x69`/`0x2E`, the AA-1/AA-2 constants, VMware `0x5658`, CALG IDs | Verified by two reviewers | — |
| V14 | CVE-2025-0411, -8088, -6218, -24054, GrimResource, ms-appinstaller (28.12.2023), the OneNote block (2304) | Verified with web sources in the Researcher's review (Section 9) | The sources in the Review D table |
| V15 | Mobile ATT&CK IDs (T1453, T1655, T1407, T1406, T1437, T1481, T1636, T1417) and the v17 changes | **Verified** (2026-10-29): IDs and names match the attack.mitre.org Mobile list | MITRE ATT&CK Mobile |
| V16 | Maintenance status of ViperMonkey and NoVmp | Reviewer note | GitHub repository activity |

---

## 15. Contributors and the Review Process

**Roles:**
- **Malware Analyst (SOC/DFIR L3):** safe environment and handling, chain of custody, the magic table and the ZIP subtype distinction, the decision tree, the file type checklists, IOC normalisation, verdict and risk scoring, the escalation package, the STIX/MISP mapping, common mistakes.
- **Cybersecurity Researcher (CTI / Detection Engineering):** delivery trends 2025-2026, the ATT&CK v17 mapping, IOC quality (Pyramid of Pain, roles, source kind), similarity metrics and their pitfalls, clustering and attribution discipline (ACH, imitability), YARA/Sigma/Suricata principles and QA, reporting by audience, confidence, TLP, OPSEC.
- **Reverse Engineer:** deep PE/ELF/Mach-O structure, the static unpacking ladder, the language/compiler ecosystem table, the disassembler workflow, library separation, deobfuscation, the anti-analysis table, crypto/key tracking, config extraction, payload and capability analysis, documentation and the quality gate.

**Process:** Each expert wrote their own draft. Then they cross-reviewed the other two drafts and did a self-critique of their own. The Researcher's review verified the CVE and campaign references in the trends section with web sources. The editor merged the three drafts into a layered structure (L1 → L2 → L3 ‖ CTI) according to the skeleton proposals of the reviews and removed duplication. The result is a single magic table, a single hash list, a single signature section, a single tool inventory, a single API set appendix, a single MOTW/CVE table and a single report template.

**Main corrections applied:**
- **Magic bytes:**
  - The OneNote GUID `{7B5C52E4-D88C-4DA7-AEB1-5378D02996D3}` and its on-disk byte sequence were corrected.
  - The RTF magic was given as `{\rt`.
  - Mach-O magics were given in on-disk byte order (`CF FA ED FE`) together with their constant names.
  - The `CAFEBABE` (fat Mach-O / Java class) distinction rule was added.
  - The DEX magic was generalised with the `dex\n0` prefix; the full LNK header with the CLSID was added.
  - It was noted that Electron asar is not ZIP.
  - Missing formats (PDF, ISO, VHD/VHDX, DMG, XAR, `.url`/`.scf`, firmware) were added to the table.
- **Tool corrections:**
  - It was stated that Cutter is rizin-based.
  - `peepdf-3` was recommended instead of `peepdf`.
  - The ≤3.8 limit was added for uncompyle6 and a decompiler table by Python version was created.
  - It was noted that encryption was removed in PyInstaller 6.0.
  - The 7-Zip 9.34-15.05 range was written for NSIS script extraction.
  - The `innounp` + IFPSTools chain was given for Inno Setup; the unverifiable "isx" was removed.
  - The R2R / single-file / NativeAOT distinction was made for .NET.
  - `@electron/asar` (offline installation) was recommended.
  - The `applescript-disassembler` + `aevt_decompile` chain was added for run-only AppleScript.
  - It was stated that Exe2Aut is dynamic.
  - The name `yr check` was corrected.
  - It was noted that PSScriptAnalyzer is a lint tool.
  - bbcrack was labelled "legacy".
  - The Speakeasy dump flag was turned into a general phrase.
  - A 5.7+ note and the kprobe alternative were added for `kallsyms_lookup_name`.
  - DIE and exiftool were removed from the hash tools; Authentihash was added.
- **Format corrections:**
  - The MSI CustomAction bitmask decoding and the NoImpersonate risk were added.
  - It was corrected that VelvetSweatshop is specific to Excel.
  - It was stated that EP = 0 is normal in a resource-only DLL.
  - The null-free shellcode criterion was softened.
  - It was noted that CheckSum = 0 is normal in a user-mode PE.
  - A warning about constant-less crypto (RC4/XOR) was added.
- **ATT&CK corrections:**
  - The wrong mapping of PE timestamp manipulation to T1070.006 was removed.
  - For a reply chain going to external recipients, T1566.001 + T1586.002 were used instead of T1534.
- **CTI and trend corrections:**
  - CVE-2025-8088 (RomCom, WinRAR 7.13) was separated from CVE-2025-6218 (a separate bug, 7.12, CISA KEV).
  - The CVE-2025-0411 context was added.
  - The ms-appinstaller (28.12.2023) and OneNote (2304) blocks were positioned as past mitigations.
  - CVE-2025-9491: the fact that Microsoft did not treat it as a vulnerability (ADV25258226) but shipped a silent display mitigation in November 2025 was written after verification with sources.
  - The T1027.017 (SVG Smuggling) mapping added in ATT&CK v17 was added for SVG.
  - It was corrected that DEX 041 is experimental in Android 16 (the earlier "Android 15+" phrase was wrong).
  - The CS watermark attribution trap and the version mapping (`0x69` = 3.x, `0x2E` = 4.x) were added.
  - The Hyper-V and QEMU MAC OUIs were added.
  - The Malpedia access phrase was removed.
  - Content search was recommended instead of the VT `pdb:` modifier.
- **Process corrections:**
  - [S]/[E]/[D] labels and evidence kind labels were added to all tools.
  - RE tool telemetry (Lumina, VT plugins, the symbol server) was added to OPSEC.
  - A per-category cap and an "example value" note were added to the risk score; weighting by YARA rule source was introduced.
  - Triggers for rule production were defined.
  - Two-way handover packages were defined.
  - L1 scope was limited to exact-hash lookups; pivots were moved to L2/CTI.
  - Unsourced rates (e.g. "90% of PDFs") were removed.

*This document is a living checklist. Section 9 should be updated every quarter, and the risk scoring model regularly with the organisation's case history.*
