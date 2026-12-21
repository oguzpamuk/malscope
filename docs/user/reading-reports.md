# Reading the Output

## 1. Summary line

```
N checks run (not applicable X, skipped Y, error Z) · M findings (critical a, high b, medium c, low d, info e) · AI score S/100 (verdict, confidence) · deterministic score D/100 · final score F/100
```

### How are checks counted?

The counting unit is the **(check, artifact) pair.** A check (e.g. `PE-005`) produces exactly one result for every analysed artifact (the root file and every extracted child):

| Status | Meaning | In the summary |
|---|---|---|
| `passed` | The check ran, no finding | Included in N |
| `hit` | The check ran and produced a finding | Included in N |
| `not_applicable` | The check does not apply to this type (e.g. a PE check on a PDF) | "not applicable X" |
| `skipped` | It applied but did not run (missing package, limit, encrypted content, timeout, configuration) | "skipped Y" |
| `error` | The check failed; the other checks continued | "error Z" |

- **N = passed + hit**: the number of pairs actually evaluated. "Checks run" counts only these.
- This always holds: `passed + hit + not applicable + skipped + error = registered checks × artifacts`.
- Patterns or YARA rules inside a check are not counted separately (one YARA directory = 1 check).
- **Coverage** = `N / (N + skipped + error)`. Below 90% a warning is shown on the console and score confidence drops.
- The sub-reason for skipped checks (`missing_dependency`, `parse_failed`, `encrypted`, `limit_reached`, `timeout`, `disabled_by_config`) is on the console and in the report's "Coverage and limitations" section.
- If a file's type was recognised but it could not be parsed (truncated OLE, corrupt ZIP/OOXML, an embedded file that cannot be opened), the dependent checks become `skipped: parse_failed` **and** a **GEN-012** ("file is corrupt or truncated", low) finding is produced as well. The evidence says which parser said what: `ole: …` comes from the analyzer, `extractor:zip: zip entry at 1234: …` from the content extractor.

### Finding count

- All matches of the same check on the same artifact are merged into **one finding** with several evidence items.
- **Suppressed** findings (when a more specific check already reported the same evidence) appear in a separate section of the report; they are **not** counted or scored.
- `info` findings are counted but do not add to the score.

## 2. Severity levels

| Level | Meaning | Effect on the score (default base points) |
|---|---|---|
| `critical` | Shows malicious intent on its own (decoded download-and-execute chain, shellcode loader, verified family rule, exploit structure) | 25 points **and a final score of at least 70** |
| `high` | Strong suspicion signal | 15 |
| `medium` | A signal that gains meaning in context | 8 |
| `low` | A weak signal that matters in aggregate | 3 |
| `info` | Context | 0 |

Severity can be raised when the evidence is strong; the finding then shows a "severity reason".

## 3. Deterministic score (always computed)

A rule-based, repeatable and explainable score (`det-v1.1.0`):

1. **Finding points** = base points × evidence factor × confidence factor.
   - The base points come from, in order: configuration (`scoring.check_points`) → the check's own points → the rule table (`rule_ref`) → the default for its severity. Each row in the report shows the source.
   - Evidence factor: `decoded-string`, `static-structure`, `static-code` = 1.0 · `static-string` = 0.7 · `inferred` = 0.5.
   - Confidence factor: high 1.0 · medium 0.85 · low 0.6.
2. **No double counting:** among findings in the same category and the same capability group (e.g. "download_exec"), only the highest-scoring one counts; the others appear in the table with 0 points and the note "dedup: counted under F-xxxx".
3. **Category caps:** delivery 0..30, structure 0..30, capability 0..50, signature −20..+20, meta 0..15.
4. The total is clamped to 0..100. With a critical finding the score is **at least 70** (floor); negative (trust) points are then zeroed.

The **contribution table** in the "Score explanation" section of the Markdown/HTML report answers "why this score?" on its own. It is also shown on the console with `-v`. The weights are example values and are not calibrated yet (`weights_calibrated: false`).

## 4. AI score vs. deterministic score

- **AI score**: a 0-100 assessment by a model that reads the finding summary (not the file itself); it comes with a verdict, confidence, a short rationale, the most influential findings, recommendations and limitations. It can weigh context and relationships between findings better than rules; but it is unverified model output and is shown separately in the report under the label **"AI rationale (model output; not verified)"**.
- **Deterministic score**: the rule model above. Always computed; it is the final score when the AI is absent or fails, and acts as an anchor when the AI is present.
- The **final score** is the AI score by default; the guard rules below apply.

### Guard (clamp) rules

| Rule | Condition | Result |
|---|---|---|
| `floor_clamp` | There is a counted **critical** finding | Final score ≥ 70, verdict `malicious` |
| `injection_no_downgrade` | A prompt-injection pattern was found in the sample (pattern scan, an `STR-007` finding or the model's own `injection_observed` flag) | The AI score **cannot go below** the deterministic score |
| `score_divergence` | `|AI − deterministic| > 30` | The score does not change; a **warning** is given — review both scores and the rationale together |
| `incomplete_no_benign` | The analysis could not complete (`analysis_incomplete`) | The verdict cannot be `likely_benign` / `no_static_evidence`; it becomes `inconclusive` |
| `limited_visibility_no_benign` | Checks were skipped because content was encrypted, unparsable, too large or too slow, or a packer / low-visibility finding (PE-001, CMB-010) exists | Same: the verdict becomes `inconclusive`, confidence at most `moderate` |
| `strict` profile (optional) | `scoring.policy_profile = "strict"` | The AI cannot be more than 30 below the deterministic score; `likely_benign` → `inconclusive` |

Every rule applied is written to the `policy_applied` list in the report (with before/after values and the reason). The source field:

- `ai`: final score = AI score
- `ai_clamped`: the AI score was raised by a guard rule
- `deterministic_fallback`: the AI was not used or gave no valid response; the reason is on the score line (`--no-ai`, `--offline`, `no_api_key`, `timeout`, `schema_invalid`, `refusal` ...)

## 5. Verdicts and score bands

| Score | Risk | Verdict |
|---|---|---|
| 70-100 | critical | `malicious` |
| 45-69 | high | `suspicious` (or `inconclusive` if visibility is limited) |
| 20-44 | medium | `suspicious` (or `inconclusive`) |
| 0-19 | low | `likely_benign` — "within the scope of static analysis" |
| — | — | `no_static_evidence`: no risk-relevant finding at all; "no malicious evidence found within the static scope" |

malscope never states with certainty that a file is harmless; it only reports the scope of the static analysis.

**Confidence:** `high` means direct evidence (decoded payload, verified rule), `moderate` several indirect but consistent signals, `low` limited visibility (packed/encrypted content, many skipped checks, low coverage). If the analysis is incomplete or visibility is limited, confidence is at most `moderate`.

## 6. Safe display

- All text from the sample is escaped: terminal control sequences (`\x1b`), right-to-left (RTLO) and zero-width characters are written visibly (`\u{202E}`).
- URLs, domains, IPs and e-mail addresses are **defanged** in human-readable outputs (`hxxps://evil[.]example`). The `iocs[].value` field in the JSON stays raw for machine use; be careful when copying.
- The HTML report has no scripts, external resources or clickable links; it carries a restrictive Content-Security-Policy.
- In the Markdown report, sample values are inside code spans or code blocks; no link/image syntax can form.

## 7. IOCs and threat intelligence

Every report lists the extracted IOCs: URLs, domains, IPv4/IPv6 addresses and e-mail addresses (`STR-001`) and file hashes, registry keys, file paths and mutex names (`STR-027`). Human-readable formats defang them; the JSON keeps raw values in `iocs[]`.

When threat-intelligence lookups ran, the console shows an `Intel` block after the score and the Markdown/HTML reports a "Threat intelligence" section:

```
Intel      : 2 indicator(s) looked up · 1 MALICIOUS · 1 not found (VirusTotal, MalwareBazaar, URLhaus, ThreatFox)
  MALICIOUS   hash   <sha256>  (submitted file)
              VirusTotal 41/62 (trojan.powershell/downloader) · MalwareBazaar not found
  NOT FOUND   domain telemetry-sync[.]top  (SCR-005, critical)
              VirusTotal not found · URLhaus not found · ThreatFox not found
```

- The first column is the combined verdict, the text in parentheses why the indicator was chosen, the second line each provider's answer (`41/62` = engines flagging / engines that answered; `[cached]` = from the local cache).
- `not found` means no provider knows the indicator; it is **not** a clean verdict — new or targeted infrastructure is usually unknown.
- If the stage did not run, the block says why (`no API key set`, `--offline`, `TLP red` ...).
- Provider permalinks are in the JSON (`threat_intel.indicators[].results[].link`); the HTML and Markdown reports contain no links on purpose.

## 8. JSON report

`schema_version: "malscope.report/1"`. Schema: `docs/schema/report.schema.json`. Important fields: `check_stats` (counts), `check_results` (all pairs), `findings`, `scoring.deterministic.contributions` (contribution table), `scoring.ai` (AI metadata: provider, model, prompt version, latency, tokens, SHA256 of the summary sent), `scoring.policy_applied`, `iocs` (raw values), `threat_intel` (status, providers, looked-up indicators with each provider's answer, `not_selected`). With `--no-ai` and `--no-intel`, two scans of the same file give identical output apart from the time fields.
