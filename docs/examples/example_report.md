# malscope report: `invoice_iso_loader.iso`

**TLP:AMBER**

## Summary (BLUF)

- **Verdict:** MALICIOUS · risk **critical** · confidence **moderate**
- **Score:** `AI 71/100 (confidence: moderate) · deterministic 71/100 · FINAL 71/100  \[source: ai\]`
- `245 checks run (not applicable 539, skipped 0, error 0) · 13 findings (critical 1, high 3, medium 4, low 2, info 3) · AI score 71/100 (malicious, moderate) · deterministic score 71/100 · final score 71/100`

## Sample identity

| Field | Value |
| --- | --- |
| Name | `invoice_iso_loader.iso` |
| SHA256 | `487aae605f451a0e6370965a33d0cc1663297acdfa2445ec1992208f1dbec2ff` |
| Size | 46.0 KB |
| Real type | `iso` |
| Claimed extension | `.iso` |
| Tool / catalog | `0.1.0` / `2026.10` |
| Run | `90c6a3b18a4c46e09d5fcf8ae6d60f4d` · `2026-12-21T19:52:40.736Z` |

## Artifact tree

```text
invoice_iso_loader.iso  [iso]
├─ DATA.DLL  [pe_dll]
└─ INVOICE.LNK  [lnk]
   └─ lnk.cmdline  [cmdline]
```

## Findings

| ID | Severity | Check | Title | Artifact |
| --- | --- | --- | --- | --- |
| `F-0004` | CRITICAL | `CMB-003` | `Container -\> LNK -\> LOLBin chain` | `invoice_iso_loader.iso` |
| `F-0001` | HIGH | `ARC-003` | `Executable content inside archive/disk image` | `invoice_iso_loader.iso` |
| `F-0002` | HIGH | `ARC-006` | `Hidden file next to a visible shortcut/executable` | `invoice_iso_loader.iso` |
| `F-0010` | HIGH | `LNK-001` | `Shortcut target is a LOLBin or script interpreter` | `invoice_iso_loader.iso \> INVOICE.LNK` |
| `F-0006` | MEDIUM | `PE-019` | `Suspicious export names` | `invoice_iso_loader.iso \> DATA.DLL` |
| `F-0011` | MEDIUM | `LNK-003` | `Shortcut runs with a hidden/minimised window` | `invoice_iso_loader.iso \> INVOICE.LNK` |
| `F-0012` | MEDIUM | `LNK-004` | `Shortcut uses a remote or document-imitating icon` | `invoice_iso_loader.iso \> INVOICE.LNK` |
| `F-0015` | MEDIUM | `SCR-006` | `LOLBin / proxy execution from script` | `invoice_iso_loader.iso \> INVOICE.LNK \> lnk.cmdline` |
| `F-0007` | LOW | `PE-028` | `No Authenticode signature` | `invoice_iso_loader.iso \> DATA.DLL` |
| `F-0009` | LOW | `GEN-006` | `High-risk executable file extension` | `invoice_iso_loader.iso \> INVOICE.LNK` |
| `F-0003` | INFO | `ARC-011` | `Disk image builder and volume metadata` | `invoice_iso_loader.iso` |
| `F-0008` | INFO | `PE-030` | `Missing DllCharacteristics security flags` | `invoice_iso_loader.iso \> DATA.DLL` |
| `F-0013` | INFO | `LNK-008` | `Shortcut builder/machine artefacts` | `invoice_iso_loader.iso \> INVOICE.LNK` |

### `F-0004` `CMB-003` — CRITICAL

- **Title:** `Container -\> LNK -\> LOLBin chain`
- **Confidence / evidence kind / category:** high / static-structure / delivery
- **Description:** `A shortcut inside an archive/disk image launches a LOLBin and is backed by a hidden file in the container, argument padding, appended data or a download command. CL 4.11, 9.2.`
- **Recommendation:** `Treat the delivery chain as malicious; analyse the hidden loader.`
- **Base severity rationale:** `critical. Chain scope: root only - a LNK with LNK-001 (LOLBin target) that has an archive/disk image`
- **FP note:** `low.`
- **Score contribution:** `15 = 15 (rule_ref) x 1 (static-structure); floor_reason`
- **ATT&CK:** `T1204.002`, `T1553.005`, `T1218`
- **Location:** `invoice_iso_loader.iso`
- **Evidence** (2/2):
  - `finding_ref` `F-0002` → `ARC-006 entry='DATA.DLL' hidden (DATA.DLL @0xa800)`
  - `finding_ref` `F-0010` → `LNK-001 LNK.TARGET_PATH=C:\\Windows\\System32\\rundll32.exe (LNK.TARGET_PATH)`

### `F-0001` `ARC-003` — HIGH

- **Title:** `Executable content inside archive/disk image`
- **Confidence / evidence kind / category:** high / static-structure / delivery
- **Description:** `The container holds executable entries (by extension or by the real type of the extracted child). Escalated for small archives (\<= 3 files) and disk images. CL 4.11, 4.12, 11.3. Severity raised: disk image delivery container.`
- **Recommendation:** `Analyse the executable children; disk images are a common MOTW bypass.`
- **Severity reason:** `disk image delivery container`
- **Base severity rationale:** `medium; high when the container has \<= 3 file entries (single executable delivery) or is a disk image (ISO/IMG/VHD are delivery containers).`
- **FP note:** `medium - software distribution archives (large multi-file archives stay medium).`
- **Score contribution:** `0 = 15 (rule_ref) x 1 (static-structure); dedup: counted under F-0004 (container_exec)`
- **ATT&CK:** `T1204.002`, `T1553.005`
- **Location:** `invoice_iso_loader.iso`
- **Evidence** (3/3):
  - `metric` `file_entries=2`
  - `field` `entry='DATA.DLL' ext=.dll` (`DATA.DLL @0xa800`)
  - `field` `entry='INVOICE.LNK' ext=.lnk` (`INVOICE.LNK @0xb000`)

### `F-0002` `ARC-006` — HIGH

- **Title:** `Hidden file next to a visible shortcut/executable`
- **Confidence / evidence kind / category:** high / static-structure / delivery
- **Description:** `The container combines hidden entries with a visible launcher (.lnk/.exe/.bat/.js/.vbs/.cmd), the classic 'shortcut starts hidden loader' delivery layout. CL 4.11. Pattern: shortcut/launcher -\> hidden loader.`
- **Recommendation:** `Analyse the hidden entries; they are usually the real payload.`
- **Base severity rationale:** ``high - \>= 1 hidden entry (ISO/Joliet/UDF hidden flag, ZIP DOS hidden/system attribute as reported in `ArchiveEntry\[.\]hidden`, or a Unix dot-name outside `__MACOSX`) and \>= 1 visible `.lnk/.exe/.bat/.js/.vbs/.cmd` in the same container. A hidden DLL/EXE/script is described as "LNK -\> hidden loader". Classic Qakbot/IcedID/BumbleBee delivery.``
- **FP note:** `low.`
- **Score contribution:** `0 = 15 (rule_ref) x 1 (static-structure); dedup: counted under F-0004 (container_exec)`
- **ATT&CK:** `T1564.001`, `T1574.001`
- **Location:** `invoice_iso_loader.iso`
- **Evidence** (2/2):
  - `field` `entry='DATA.DLL' hidden` (`DATA.DLL @0xa800`)
  - `field` `entry='INVOICE.LNK' visible launcher` (`INVOICE.LNK @0xb000`)

### `F-0010` `LNK-001` — HIGH

- **Title:** `Shortcut target is a LOLBin or script interpreter`
- **Confidence / evidence kind / category:** high / static-structure / capability
- **Description:** `The shortcut launches a living-off-the-land binary or script interpreter (cmd, powershell, mshta, rundll32, wscript ...) instead of opening a document. CL 4.10.`
- **Recommendation:** `Review the command line (cmdline child) and the SCR findings raised on it.`
- **Base severity rationale:** `high - routinely seen in attack chains, unusual in mail/download context.`
- **FP note:** `medium - corporate management shortcuts.`
- **Score contribution:** `20 = 20 (rule_ref) x 1 (static-structure)`
- **ATT&CK:** `T1204.002`, `T1218`
- **Location:** `invoice_iso_loader.iso \> INVOICE.LNK`
- **Evidence** (2/2):
  - `field` `LNK.TARGET_PATH=C:\\Windows\\System32\\rundll32.exe` (`LNK.TARGET_PATH`)
  - `metric` `lolbin=rundll32`

### `F-0006` `PE-019` — MEDIUM

- **Title:** `Suspicious export names`
- **Confidence / evidence kind / category:** high / static-structure / capability
- **Description:** `Export names indicate reflective loading, minimal rundll32/regsvr32 entry points or a fake export table (CL 4.1, 6.7).`
- **Recommendation:** `Inspect the exported entry points; ReflectiveLoader implies in-memory loading.`
- **Base severity rationale:** ``medium; high for `ReflectiveLoader` - rundll32/regsvr32 loading and reflective DLL loading indicators (CL 4.1, 6.7).``
- **FP note:** ``medium (COM servers export `DllRegisterServer` - hence the unsigned and few-exports conditions).``
- **Score contribution:** `10 = 10 (rule_ref) x 1 (static-structure)`
- **ATT&CK:** `T1620`, `T1218.011`
- **Location:** `invoice_iso_loader.iso \> DATA.DLL`
- **Evidence** (1/1):
  - `export` `DllRegisterServer (\<=3 exports, unsigned)`

### `F-0011` `LNK-003` — MEDIUM

- **Title:** `Shortcut runs with a hidden/minimised window`
- **Confidence / evidence kind / category:** high / static-structure / capability
- **Description:** `The shortcut starts a LOLBin minimised (ShowCommand 2/7) or its arguments request a hidden window (-w hidden, /min, --headless, vbHide). CL 4.10.`
- **Recommendation:** `Review the launched command; hidden windows conceal execution from the user.`
- **Base severity rationale:** `medium - hides the console from the user.`
- **FP note:** `low-medium.`
- **Score contribution:** `8 = 8 (severity_default) x 1 (static-structure)`
- **ATT&CK:** `T1564.003`
- **Location:** `invoice_iso_loader.iso \> INVOICE.LNK`
- **Evidence** (2/2):
  - `field` `LNK.SHOW_COMMAND=7 (SW_SHOWMINNOACTIVE)` (`LNK.SHOW_COMMAND`)
  - `field` `LNK.TARGET_PATH=C:\\Windows\\System32\\rundll32.exe` (`LNK.TARGET_PATH`)

### `F-0012` `LNK-004` — MEDIUM

- **Title:** `Shortcut uses a remote or document-imitating icon`
- **Confidence / evidence kind / category:** high / static-structure / delivery
- **Description:** `The shortcut icon is loaded from a remote location (UNC/WebDAV/URL, NTLM leak) or imitates a document application while the target is a LOLBin. CL 4.10.`
- **Recommendation:** `Treat remote icons as NTLM leak attempts; compare icon and real target.`
- **Base severity rationale:** ``medium for (b); high for (a) - `ICON_LOCATION` (or IconEnvironmentDataBlock): (a) starts with `\\\\\\\\`, `http` or `file://` - remote icon, also an NTLM leak; (b) the target is a LOLBin while the icon shows a document/folder application (`shell32.dll` index in {1,3,4,70,71,134,175,267}, `imageres.dll`, `msedge.exe`, `AcroRd32.exe`, `WINWORD.EXE`, `EXCEL.EXE` or a `.pdf`/`.docx` file).``
- **FP note:** `medium for (b).`
- **Score contribution:** `10 = 10 (rule_ref) x 1 (static-structure)`
- **ATT&CK:** `T1036.008`, `T1187`, `T1027.012`
- **Location:** `invoice_iso_loader.iso \> INVOICE.LNK`
- **Evidence** (2/2):
  - `field` `LNK.ICON_LOCATION=C:\\Windows\\System32\\imageres.dll,2` (`LNK.ICON_LOCATION`)
  - `field` `LNK.TARGET_PATH=C:\\Windows\\System32\\rundll32.exe` (`LNK.TARGET_PATH`)

### `F-0015` `SCR-006` — MEDIUM

- **Title:** `LOLBin / proxy execution from script`
- **Confidence / evidence kind / category:** high / static-structure / capability
- **Description:** `The script launches a living-off-the-land binary or interpreter (mshta, rundll32, regsvr32, certutil, cmd /c, WScript\[.\]Shell\[.\]Run, Start-Process, subprocess). Escalated when the argument holds a URL or an interpreter chain. CL 4.5.`
- **Recommendation:** `Reconstruct the full command line and review the launched program's arguments.`
- **Base severity rationale:** ``medium; high when the LOLBin argument holds a URL or an interpreter chain (`cmd /c powershell`, `mshta vbscript:`).``
- **FP note:** `medium - administration scripts.`
- **Score contribution:** `0 = 10 (rule_ref) x 1 (static-structure); dedup: counted under F-0010 (lolbin_exec)`
- **ATT&CK:** `T1218`, `T1202`
- **Location:** `invoice_iso_loader.iso \> INVOICE.LNK \> lnk\[.\]cmdline`
- **Evidence** (1/1):
  - `pattern` `rundll32.exe DATA.DLL,DllRegisterServer` (`L1 @0x14`)

### `F-0007` `PE-028` — LOW

- **Title:** `No Authenticode signature`
- **Confidence / evidence kind / category:** high / static-structure / signature
- **Description:** `The PE carries no embedded Authenticode signature (CL 3.7).`
- **Recommendation:** `Weak signal; weigh it together with other findings.`
- **Base severity rationale:** `low - weak signal (CL 11.3: +5); catalog-signed system files also lack an embedded signature (CL 3.7).`
- **FP note:** `high (most open-source and in-house tools are unsigned).`
- **Score contribution:** `5 = 5 (rule_ref) x 1 (static-structure)`
- **Location:** `invoice_iso_loader.iso \> DATA.DLL`
- **Evidence** (1/1):
  - `field` `IMAGE_DIRECTORY_ENTRY_SECURITY size=0`

### `F-0009` `GEN-006` — LOW

- **Title:** `High-risk executable file extension`
- **Confidence / evidence kind / category:** high / static-structure / delivery
- **Description:** `The extension belongs to a set of executable or shell-handled formats that are rarely legitimate as mail attachments or downloads (CL 3.2).`
- **Recommendation:** `Confirm the sender and purpose before the file is opened by a user.`
- **Base severity rationale:** `low - a weak signal on its own - these extensions are rarely legitimate in a mail/download context (CL 3.2).`
- **FP note:** ``medium (internal `.url`/`.lnk` deployments).``
- **Score contribution:** `3 = 3 (severity_default) x 1 (static-structure)`
- **ATT&CK:** `T1204.002`
- **Location:** `invoice_iso_loader.iso \> INVOICE.LNK`
- **Evidence** (1/1):
  - `field` `extension=.lnk`

### `F-0003` `ARC-011` — INFO

- **Title:** `Disk image builder and volume metadata`
- **Confidence / evidence kind / category:** high / static-structure / meta
- **Description:** `Reports volume label, system/application id (image builder) and creation date of the disk image, plus any filesystem-view mismatch, as clustering context. CL 4.11.`
- **Recommendation:** `Use the builder and volume label to cluster related images.`
- **Base severity rationale:** `info - context only - Primary Volume Descriptor fields (volume label, system id, application id such as IMGBURN/MKISOFS/OSCDIMG/POWERISO/PYCDLIB/GENISOIMAGE, creation date) cluster images from the same builder. A filesystem-view mismatch tag (ISO9660 vs Joliet/UDF) is added as evidence.`
- **FP note:** `not applicable. Hit only when volume metadata exists.`
- **Score contribution:** `0 = 0 (severity_default) x 0; info`
- **Location:** `invoice_iso_loader.iso`
- **Evidence** (5/5):
  - `field` `volume.application_id=PYCDLIB`
  - `field` `volume.creation_date=2024010100000000`
  - `field` `volume.system_id=MALSCOPE-TEST`
  - `field` `volume.volume_label=MALSCOPE`
  - `field` `builder=PYCDLIB`

### `F-0008` `PE-030` — INFO

- **Title:** `Missing DllCharacteristics security flags`
- **Confidence / evidence kind / category:** high / static-structure / structure
- **Description:** `ASLR, DEP or CFG opt-in flags are missing from the optional header (CL 4.1).`
- **Recommendation:** `Context only; relevant when combined with a modern linker version.`
- **Base severity rationale:** ``info; low when all three are missing and `MajorLinkerVersion \>= 11` (`PeModel.linker_major`).``
- **FP note:** `high (info), medium (low).`
- **Score contribution:** `0 = 0 (severity_default) x 0; info`
- **Location:** `invoice_iso_loader.iso \> DATA.DLL`
- **Evidence** (1/1):
  - `field` `DllCharacteristics lacks GUARD_CF`

### `F-0013` `LNK-008` — INFO

- **Title:** `Shortcut builder/machine artefacts`
- **Confidence / evidence kind / category:** high / static-structure / meta
- **Description:** `Reports the TrackerDataBlock machine id, Droid-derived MAC address, volume serial, drive type and times of the shortcut as clustering pivots. CL 4.10 (ExtraData).`
- **Recommendation:** `Use machine id and MAC to cluster shortcuts from the same builder.`
- **Base severity rationale:** ``info - context only, no score - TrackerDataBlock `MachineID` (NetBIOS), the MAC address derived from the Droid file GUID, LinkInfo volume serial and drive type, and header times. They link shortcuts produced on the same machine (CTI pivot). Values are not masked here (attacker infrastructure); the AI copy is redacted by the 03 rules.``
- **FP note:** `not applicable. Hit only when machine id, MAC or volume serial exists.`
- **Score contribution:** `0 = 0 (severity_default) x 0; info`
- **Location:** `invoice_iso_loader.iso \> INVOICE.LNK`
- **Evidence** (7/7):
  - `field` `LNK.TRACKER.MACHINE_ID=malscope-pc` (`LNK.TRACKER.MACHINE_ID`)
  - `field` `LNK.TRACKER.DROID_MAC=00:50:56:c0:00:01` (`LNK.TRACKER.DROID_MAC`)
  - `field` `LNK.LINKINFO.VOLUME_SERIAL=1234ABCD` (`LNK.LINKINFO.VOLUME_SERIAL`)
  - `field` `LNK.LINKINFO.DRIVE_TYPE=3` (`LNK.LINKINFO.DRIVE_TYPE`)
  - `field` `LNK\[.\]TIME\[.\]CREATION=2024-01-01T00:46:47.603200Z` (`LNK\[.\]TIME\[.\]CREATION`)
  - `field` `LNK\[.\]TIME\[.\]ACCESS=2024-01-01T00:46:47.603200Z` (`LNK\[.\]TIME\[.\]ACCESS`)
  - `field` `LNK\[.\]TIME\[.\]WRITE=2024-01-01T00:46:47.603200Z` (`LNK\[.\]TIME\[.\]WRITE`)

## Suppressed findings (not counted or scored)

- `F-0005` `STR-011` `LOLBin proxy-execution command line` → suppressed by `F-0014`
- `F-0014` `STR-011` `LOLBin proxy-execution command line` → suppressed by `F-0016`
- `F-0016` `STR-011` `LOLBin proxy-execution command line` → suppressed by `SCR-006`

## ATT&CK techniques

- `T1027.012`: `F-0012`
- `T1036.008`: `F-0012`
- `T1187`: `F-0012`
- `T1202`: `F-0015`
- `T1204.002`: `F-0001`, `F-0004`, `F-0009`, `F-0010`
- `T1218`: `F-0004`, `F-0010`, `F-0015`
- `T1218.011`: `F-0006`
- `T1553.005`: `F-0001`, `F-0004`
- `T1564.001`: `F-0002`
- `T1564.003`: `F-0011`
- `T1574.001`: `F-0002`
- `T1620`: `F-0006`

## IOCs (defanged)

-

## Threat intelligence (passive lookups)

`not used: no API key set (MALSCOPE_ABUSECH_API_KEY, MALSCOPE_ABUSEIPDB_API_KEY, MALSCOPE_VT_API_KEY)`


## Score explanation

- Final: **71/100** (source `ai`, clamped: no)
- Deterministic (`det-v1.1.0`, calibrated: False): **71/100** (raw total 71)
- Floor: 70 (`F-0004`)

| Category | Raw | Cap | Result |
| --- | --- | --- | --- |
| delivery | 28 | [0, 30] | 28 |
| structure | 0 | [0, 30] | 0 |
| capability | 38 | [0, 50] | 38 |
| signature | 5 | [-20, 20] | 5 |
| meta | 0 | [0, 15] | 0 |

| Finding | Check | Category | Base points | Source | Evidence | Factor | Points | Note |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `F-0001` | `ARC-003` | delivery | 15 | `rule_ref` | static-structure | 1 | 0 | `dedup: counted under F-0004 (container_exec)` |
| `F-0002` | `ARC-006` | delivery | 15 | `rule_ref` | static-structure | 1 | 0 | `dedup: counted under F-0004 (container_exec)` |
| `F-0003` | `ARC-011` | meta | 0 | `severity_default` | static-structure | 0 | 0 | `info` |
| `F-0004` | `CMB-003` | delivery | 15 | `rule_ref` | static-structure | 1 | 15 | `floor_reason` |
| `F-0006` | `PE-019` | capability | 10 | `rule_ref` | static-structure | 1 | 10 |  |
| `F-0007` | `PE-028` | signature | 5 | `rule_ref` | static-structure | 1 | 5 |  |
| `F-0008` | `PE-030` | structure | 0 | `severity_default` | static-structure | 0 | 0 | `info` |
| `F-0009` | `GEN-006` | delivery | 3 | `severity_default` | static-structure | 1 | 3 |  |
| `F-0010` | `LNK-001` | capability | 20 | `rule_ref` | static-structure | 1 | 20 |  |
| `F-0011` | `LNK-003` | capability | 8 | `severity_default` | static-structure | 1 | 8 |  |
| `F-0012` | `LNK-004` | delivery | 10 | `rule_ref` | static-structure | 1 | 10 |  |
| `F-0013` | `LNK-008` | meta | 0 | `severity_default` | static-structure | 0 | 0 | `info` |
| `F-0015` | `SCR-006` | capability | 10 | `rule_ref` | static-structure | 1 | 0 | `dedup: counted under F-0010 (lolbin_exec)` |

### AI rationale (model output; not verified)

- status `ok` · provider `mock` · model `mock-1` · prompt `malscope-score-v1.1.0` · attempts 1 · 5 ms · token 100/50 · payload 7172 B (`12b5cc06a15ecbf9812831f46a698219bbe22694cc0c0f83b72ef694e396365f`)
- AI score: **71/100** (malicious, moderate)

```text
Mock provider echoed the deterministic baseline; top finding F-0004.
```

- `F-0004` `increases_risk` `moderate`: `Listed by the pipeline.`
- `F-0001` `increases_risk` `moderate`: `Listed by the pipeline.`
- `F-0010` `increases_risk` `moderate`: `Listed by the pipeline.`

**Recommended actions:**

- `Gather context`

**Limitations:**

- `Mock provider: no model was consulted`

## Coverage and limitations

- Evaluated (passed + hit): 245 · not applicable: 539 · skipped: 0 · error: 0 · coverage: 100.0%

---

_Method: static analysis only; the sample was not executed._
