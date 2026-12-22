# CLI Reference

```
malscope scan PATH [PATH ...] [options]
malscope checks list [--type TYPE] [--family FAM] [--severity SEV] [--all] [--format table|json]
malscope checks show CHECK_ID_OR_SLUG [--format text|json]
malscope config show [-c FILE] [--format toml|json]
malscope version
malscope --help | --version
```

> The format flags (`--json`, `--md`, `--html`) can be used without a value, so write the target paths **first**: `malscope scan file.bin --json`.

## `malscope scan`

### Output

| Option | Description |
|---|---|
| `--json [OUT]` | JSON report. With one target `OUT` is a file path; with several it is a directory (`OUT/<sha256>.json`). Without a value: `--out-dir/<sha256>.json`. |
| `--md [OUT]` | Markdown report (same rules). |
| `--html [OUT]` | Single-file HTML report (same rules). |
| `-o, --out-dir DIR` | Default report directory (configuration: `report.out_dir`, default `./malscope-reports`). A relative path is resolved against the **working directory**; see [Report directory](#report-directory). |
| `--min-severity SEV` | Filters the **display** only (`info`..`critical`). Does not change counts or scores. |
| `--all-findings` | Show all findings on the console (default: the first 10). |
| `-q, --quiet` | Do not print the console summary. |
| `--no-color` | Disable ANSI colours (the `NO_COLOR` environment variable is also honoured). Text from the sample is escaped in every case. |

### AI scoring

| Option | Description |
|---|---|
| `--no-ai` | The AI is not used; the deterministic score is the final score. |
| `--ai` | Enables the AI even if the configuration has `ai.enabled = false`. **Does not remove the key requirement.** Cannot be combined with `--no-ai` (exit 2). |
| `--offline` | All network access disabled: no AI provider is created and no threat-intelligence lookup is made. Same as `MALSCOPE_OFFLINE=1`. |
| `--ai-provider anthropic\|mock` | Overrides the provider. `mock` uses no network and needs no key (for trying things out). |
| `--debug-ai-payload FILE` | Writes the **masked** summary sent to the AI to a file with `0600` permissions. The file may still be sensitive; do not render it. |

### Threat intelligence

| Option | Description |
|---|---|
| `--no-intel` | No threat-intelligence lookups for this scan (same as `MALSCOPE_NO_INTEL=1`). The IOCs are still extracted and listed. |

Lookups run only for providers whose key is set (`malscope auth login --provider …`, or the environment variables `MALSCOPE_VT_API_KEY` (VirusTotal), `MALSCOPE_ABUSECH_API_KEY` (MalwareBazaar, URLhaus, ThreatFox), `MALSCOPE_ABUSEIPDB_API_KEY` (AbuseIPDB)). See [AI configuration and privacy](ai-and-privacy.md#threat-intelligence-lookups) for what is looked up.

### Limits and checks

| Option | Description |
|---|---|
| `-c, --config FILE` | TOML configuration file (see below). |
| `--max-depth N` | Nested extraction depth (default 8). |
| `--max-file-size SIZE` | Root file size limit, e.g. `512MB`, `10k`. |
| `--timeout SEC` | Timeout per root file. |
| `--max-files N` | Maximum files in a directory scan. Beyond it the listing stops; a warning appears on stderr and in the batch summary, and `summary.json` contains `truncated: true`. |
| `--enable GLOB` / `--disable GLOB` | Check ID or slug glob (repeatable), e.g. `--disable 'GEN-006'`. Disabled checks count as `skipped: disabled_by_config`. |
| `--yara-rules DIR` | YARA rules directory (repeatable; needs `yara-python`). |
| `--fail-on low\|medium\|high\|critical` | Exit 10 if **at least one** unsuppressed (counted) **finding has a severity** at or above this threshold (PRD AC-25). The final score / risk level does not take part in this decision: a file with only medium findings gives exit 0 with `--fail-on high`. Suppressed findings (`suppressed_by` set) are not counted. |
| `--jobs N` | Number of files scanned in parallel. |
| `--follow-symlinks` | Follow symbolic links: both inside directories and file/directory symlinks given on the command line. The link is opened through its real target; the report shows the link's name. Default: not followed, skipped and listed with the reason. |
| `--tlp clear\|green\|amber\|amber+strict\|red` | TLP label of the case (default: `[report] tlp`, which defaults to `amber`). The label is written to the JSON (`tlp`), Markdown, HTML and console reports. `red`: the AI provider is **never called**; the report shows `ai.status=disabled`, `ai.reason=tlp_red`. `amber+strict` and `red`: no hashes are added to the summary sent to the AI. |
| `--allow-root` | Silences the running-as-root warning (not recommended; SEC-06). |
| `--keep-extracted DIR` | Accepted; not supported in this version, a warning is printed. |

### Logging

| Option | Description |
|---|---|
| `-v` / `-vv` | INFO / DEBUG log (stderr). `-v` also shows the deterministic contribution table on the console. |
| `--log-format text\|json` | Log format (`MALSCOPE_LOG_FORMAT`). |

### Skipped and duplicate targets

- A path given on the command line that **does not exist, cannot be read, is a symlink without `--follow-symlinks`, or is a FIFO/device/socket** is not scanned; stderr shows `malscope: could not analyse: <name>: <reason>`. If other targets were scanned the exit code is **3**; if **no target could be scanned** it is **2** ("no scannable target found").
- Files skipped while walking a directory (symlinks, FIFOs, unreadable files) are not errors: stderr shows `malscope: warning: skipped: <name>: <reason>` and they appear in the `skipped` list of `summary.json`.
- If the same file is given more than once (same path, hard link, followed symlink) or two files have the same content (SHA256), it is scanned **once**; the others appear as warnings and in the `duplicates` list of `summary.json`.

`summary.json` (written for multi-target scans) fields: `files` (one row per file), `failed`, `skipped`, `duplicates`, `truncated`, `warnings`.

### Report directory

The default `report.out_dir = "./malscope-reports"` is a **relative** path and is created under whatever directory you run malscope from. Reports contain IOCs and file names derived from the sample, so:

- If you run from inside a git repository, choose a directory outside it with `-o` (e.g. `-o ~/malscope-reports`) or add `malscope-reports/` to `.gitignore`.
- If the report directory is **inside a scanned directory**, malscope warns (`the report directory is inside a scanned directory`): on the next scan the reports would be scanned like samples.
- Files are created with `0600` permissions and directories with `0700`.

## `malscope config show`

Prints the effective configuration (all layers merged) as TOML; the comment at the end of each line shows the source that set the value (`defaults`, user file, `--config FILE`, `env`). `--format json` gives the same information in machine-readable form (`config`, `value_sources`, `sources`, `secrets`).

API keys are not part of the configuration; `MALSCOPE_AI_API_KEY`, `ANTHROPIC_API_KEY` and `MALSCOPE_REDACTION_KEY` are shown only as **set / unset**, and their values are never written (PRD AC-27). An invalid configuration gives exit 2.

## `malscope auth`

Stores the API keys for the AI score and the threat-intelligence lookups, so they need not live in your shell profile.

| Command | What it does |
|---|---|
| `malscope auth login [--provider P]` | Asks for the key at a hidden prompt (interactive terminal only; the key is never an argument) and stores it in the OS keychain (`keyring` extra) or, without one, in `credentials.json` in the user config directory (`0600`) |
| `malscope auth status` | For each provider: masked key (`…1a2b`) and its source (`env`, `keychain`, `file`, `not set`), plus the store in use |
| `malscope auth logout [--provider P]` | Deletes the stored key from the keychain and the file |

`P` is `ai` (default, Anthropic), `virustotal`, `abusech` (MalwareBazaar, URLhaus, ThreatFox) or `abuseipdb`. A scan takes each key from the environment variable first (`MALSCOPE_AI_API_KEY`, `MALSCOPE_VT_API_KEY`, `MALSCOPE_ABUSECH_API_KEY`, `MALSCOPE_ABUSEIPDB_API_KEY`), then the keychain, then the file. Exit 2 when the key is not accepted or no terminal is available.

## Exit codes

| Code | Meaning |
|---|---|
| `0` | All targets were analysed. Check errors, `analysis_incomplete` and AI errors do **not** change the exit code. |
| `1` | Internal error (unexpected exception, pipeline module could not be loaded). |
| `2` | Usage or configuration error (invalid argument, TOML error, key in the config, `--ai` + `--no-ai`) or **no scannable target** (all given paths missing, unreadable or skipped). |
| `3` | At least one target could not be analysed (path missing, unreadable, unfollowed symlink, special file, worker error, integrity error) or a report could not be written. |
| `10` | `--fail-on SEV`: at least one unsuppressed finding has severity `SEV` or higher. |
| `130` | Cancelled by the user (Ctrl+C). |

If several conditions apply, precedence is: `2 > 1 > 3 > 10 > 0`.

## Configuration (TOML)

Source precedence: **CLI > `MALSCOPE_*` environment variables > `--config FILE` (or `MALSCOPE_CONFIG`) > `~/.config/malscope/config.toml` > built-in defaults.** No configuration is loaded automatically from the scanned directory or the working directory. An unknown key or a wrong type gives exit 2.

```toml
[ai]
enabled = true                  # still does nothing without a key
allow_anthropic_env_key = false # if true, ANTHROPIC_API_KEY is accepted too
provider = "anthropic"          # anthropic | mock
model = "claude-sonnet-5-5"
effort = "medium"               # low | medium | high | xhigh | max
timeout_s = 60
min_severity = "low"            # the AI is not called if the highest finding is below this
max_payload_bytes = 32768       # upper bound of the summary sent to the AI
# there are no temperature / top_p fields; secret fields such as api_key give exit 2

[redaction]
enabled = true
org_keywords = ["acmecorp"]             # sent to the AI as <ORG>
internal_domains = ["corp.acme.example"] # sent to the AI as <INTERNAL_HOST>

[scoring]
policy_profile = "prd"          # prd | strict
[scoring.check_points]          # per-check points override
"PE-010" = 20

[report]
formats = ["console", "json"]
out_dir = "./malscope-reports"
```

### All configuration keys

The tables below are generated from `src/malscope/config/defaults.toml` with `python tools/gen_config_doc.py` (a test verifies the document is up to date). To see the effective values and their sources: `malscope config show`.

<!-- BEGIN config-keys: generated by tools/gen_config_doc.py, do not edit -->

#### `[limits]`

Resource and safety limits (PRD NFR-03, 04_SECURITY SEC-10). Reaching a limit does not stop the analysis; the report shows `limit_events` and `analysis_incomplete`.

| Key | Default | Description |
|---|---|---|
| `max_root_size` | `536870912` | Maximum bytes of the root file read into memory (`--max-file-size`). The rest is not analysed; SHA256 is still computed over the whole file. |
| `max_depth` | `8` | Nested extraction depth (`--max-depth`). Beyond it a child is listed as `not_analyzed: limit_reached`. |
| `max_children_per_artifact` | `1000` | Maximum children extracted from one artifact. |
| `max_artifacts_per_root` | `5000` | Maximum artifacts per root (tree size). |
| `max_total_unpacked_bytes` | `2147483648` | Total bytes unpacked/decoded per root (zip bomb protection). |
| `max_compression_ratio` | `100` | Upper bound of an entry's unpacked/compressed ratio. |
| `compression_ratio_min_size` | `10485760` | Unpacked size at which the ratio check starts. |
| `root_timeout_s` | `300` | Total time per root (`--timeout`). Beyond it the remaining checks become `skipped: timeout`. |
| `check_timeout_s` | `10` | Time limit of a single check. |
| `memory_bytes` | `2147483648` | Worker memory budget (RLIMIT_AS is `worker_as_multiplier_pct` percent of it). |
| `max_files_per_scan` | `10000` | Maximum files in a directory scan (`--max-files`). Beyond it listing stops; a warning appears on the console and in `summary.json` (`truncated: true`). |
| `max_child_in_memory` | `67108864` | Maximum size of a single child held in memory. |
| `max_entry_size` | `536870912` | Maximum declared/unpacked size of an archive entry. |
| `max_decode_layers` | `8` | Nested decoding layers (gzip inside base64 ...). |
| `max_pdf_filter_chain` | `5` | Maximum filters per PDF stream. |
| `max_pdf_stream_output` | `67108864` | Maximum size of a single decoded PDF stream. |
| `max_archive_entries_listed` | `100000` | Maximum archive entries listed. |
| `max_entry_name_bytes` | `4096` | Maximum length of an archive entry name. |
| `regex_window_bytes` | `65536` | Window size scanned by regexes (ReDoS protection). |
| `regex_line_bytes` | `16384` | Maximum bytes per line for line-based regexes. |
| `max_strings_per_artifact` | `200000` | Maximum strings extracted per artifact. |
| `max_string_chars` | `4096` | Maximum length of a single string. |
| `max_iocs_per_root` | `10000` | Maximum IOCs per root. |
| `max_findings_per_root` | `5000` | Maximum findings per root. |
| `max_parse_depth` | `256` | Nested parse depth in structures such as XML/PDF/RTF. |
| `max_ipc_message_bytes` | `16777216` | Maximum size of one message between worker and parent. |
| `max_archive_passwords` | `10` | Maximum passwords tried on an encrypted archive. |
| `artifact_timeout_s` | `120` | Watchdog time per artifact (ADR-07). |
| `max_worker_restarts` | `3` | Worker restarts per root. |
| `worker_as_multiplier_pct` | `150` | RLIMIT_AS = `memory_bytes` x this percent / 100. |
| `worker_cpu_grace_s` | `30` | RLIMIT_CPU = `root_timeout_s` + this time. |

#### `[checks]`

Check selection and per-check settings.

| Key | Default | Description |
|---|---|---|
| `enable` | `[]` | Only checks matching these ID/slug globs run (`--enable`); empty = all. |
| `disable` | `[]` | Checks matching these globs become `skipped: disabled_by_config` (`--disable`). |
| `archive_passwords` | `["infected", "malware", "virus"]` | Passwords tried on encrypted archives (at most `limits.max_archive_passwords`). |
| `yara_rule_dirs` | `[]` | YARA rule directories (`--yara-rules`; needs `yara-python`). If empty, GEN-020 is `not_applicable`. |
| `installer_allowlist` | `[]` | Host or host/path prefixes of official one-line installers for SCR-005. |

#### `[checks.params]`

Per-check thresholds, e.g. `min_entropy = 7.2` under `[checks.params."PE-003"]`. Valid parameter names are listed by `malscope checks show ID`.

#### `[checks.severity]`

Per-check severity override: `"GEN-006" = "info"`. The finding shows `severity_base` (catalog) and `severity` (override) in the report.

#### `[scoring]`

Deterministic score (03_AI_SCORING).

| Key | Default | Description |
|---|---|---|
| `policy_profile` | `"prd"` | `prd` or `strict` (`strict`: the AI cannot go below the deterministic score by more than `ai.divergence_threshold`). |
| `weights_file` | `""` | Deterministic weights file; empty = the bundled `weights.toml`. |

#### `[scoring.check_points]`

Per-check points override: `"PE-010" = 20`.

#### `[ai]`

AI-assisted score (ADR-04/05). The API key is **never** written here; it comes from `malscope auth login` or the `MALSCOPE_AI_API_KEY` environment variable (a field such as `api_key` in the config gives exit 2).

| Key | Default | Description |
|---|---|---|
| `enabled` | `true` | Whether the AI score is on. Still does nothing without a key (`--no-ai` and `MALSCOPE_NO_AI=1` turn it off). |
| `allow_anthropic_env_key` | `false` | If `true`, `ANTHROPIC_API_KEY` is accepted too. |
| `provider` | `"anthropic"` | `anthropic` or `mock` (`mock` uses no network). |
| `model` | `"claude-sonnet-5-5"` | Model name. |
| `effort` | `"medium"` | `low` | `medium` | `high` | `xhigh` | `max`. |
| `thinking` | `"adaptive"` | `adaptive` (default) or `minimal`. |
| `timeout_s` | `60.0` | AI request timeout (seconds). |
| `max_retries` | `2` | Retries on transient errors. |
| `max_output_tokens` | `8000` | Maximum tokens for the response. |
| `prompt_version` | `"malscope-score-v1.1.0"` | System prompt version (written into the report). |
| `prompt_cache` | `true` | Whether to use prompt caching. |
| `min_severity` | `"low"` | The AI is not called if the highest finding is below this. |
| `share_deterministic` | `true` | Whether the deterministic score and contributions are sent to the AI. |
| `send_hashes` | `true` | Whether file hashes are sent to the AI. |
| `max_payload_bytes` | `32768` | Upper bound of the summary sent to the AI. |
| `max_findings_sent` | `80` | Maximum findings sent to the AI. |
| `max_evidence_chars_per_finding` | `256` | Evidence characters sent per finding. |
| `divergence_threshold` | `30` | In the `strict` profile, the maximum points the AI score may fall below the deterministic score. |
| `critical_floor` | `70` | Lower bound of the final score when an unsuppressed critical finding exists (ADR-06). |

#### `[intel]`

Passive threat-intelligence lookups of the important IOCs (file hashes, URLs, domains, IPs) at VirusTotal, MalwareBazaar, URLhaus, ThreatFox and AbuseIPDB. Nothing is uploaded. API keys come from `malscope auth login --provider …` or `MALSCOPE_VT_API_KEY`, `MALSCOPE_ABUSECH_API_KEY` and `MALSCOPE_ABUSEIPDB_API_KEY`; a provider without a key is skipped. `--offline`, `--no-intel`, `MALSCOPE_NO_INTEL=1` and TLP `amber+strict`/`red` disable the stage.

| Key | Default | Description |
|---|---|---|
| `enabled` | `true` | Whether the lookups run (`--no-intel` turns them off per scan). |
| `providers` | `["virustotal", "malwarebazaar", "urlhaus", "threatfox", "abuseipdb"]` | Providers to use (each still needs its API key). |
| `min_severity` | `"medium"` | A URL/domain/IP is looked up only when linked to a finding of at least this severity (named in its evidence, or in an artifact with a high/critical finding). The submitted file's hash is always looked up. |
| `max_hashes` | `3` | File hashes per report (the submitted file counts as one; embedded executables/scripts follow, strongest finding first). |
| `max_network` | `5` | URL/domain/IP indicators per report. |
| `query_embedded_hashes` | `false` | Also look up hashes that are only mentioned in the content. |
| `timeout_s` | `15.0` | Timeout of one request (seconds). |
| `max_total_s` | `150.0` | Time budget for all lookups of one report; the rest is reported as `skipped`. |
| `vt_requests_per_minute` | `4` | VirusTotal rate limit (public API: 4). |
| `vt_malicious_min` | `3` | VirusTotal engines that must flag an indicator before it counts as malicious (fewer: suspicious). |
| `cache_ttl_hours` | `24` | Lifetime of cached answers in `~/.cache/malscope` (0 disables the cache). |

#### `[redaction]`

Masking of the summary sent to the AI (NFR-04).

| Key | Default | Description |
|---|---|---|
| `enabled` | `true` | Whether masking is applied before sending to the AI. |
| `org_keywords` | `[]` | Sent to the AI as `<ORG>`. |
| `internal_domains` | `[]` | Sent to the AI as `<INTERNAL_HOST>`. |

#### `[targeting]`

Targeting keywords (GEN-023).

| Key | Default | Description |
|---|---|---|
| `keywords` | `[]` | Targeting indicators such as organisation, domain or product names (GEN-023 looks for them in the sample). |

#### `[ioc]`

IOC allowlist (false-positive reduction).

| Key | Default | Description |
|---|---|---|
| `allowlist` | `[]` | Known legitimate hosts/domains: removed from the IOC list and from STR-001/HTM-009/WIN/LNK external-host decisions. |

#### `[report]`

Report outputs.

| Key | Default | Description |
|---|---|---|
| `formats` | `["console", "json"]` | Default outputs: `console`, `json`, `md`, `html`. If `--json/--md/--html` is given on the command line, only those are written. |
| `out_dir` | `"./malscope-reports"` | Report directory (`-o`). A relative path is resolved against the **working directory**; a warning is shown if it is inside a scanned directory. |
| `min_severity` | `"info"` | Display filter only (`--min-severity`); does not change counts or scores. |
| `tlp` | `"amber"` | TLP label of the case (`--tlp`): `clear`, `green`, `amber`, `amber+strict`, `red`. With `red` the AI is never called; with `amber+strict`/`red` no hashes are sent to the AI; the label is written into every report. |

#### `[plugins]`

Third-party check packages (SEC-81).

| Key | Default | Description |
|---|---|---|
| `allow` | `[]` | Third-party check distributions allowed to load. |

#### `[paths]`

Temporary file location.

| Key | Default | Description |
|---|---|---|
| `temp_root` | `""` | Root of the temporary directory; empty = system temp directory (0700 subdirectory). |

<!-- END config-keys -->

Environment variables: `MALSCOPE_AI_API_KEY` (secret), `ANTHROPIC_API_KEY` (only with opt-in), `MALSCOPE_OFFLINE=1`, `MALSCOPE_NO_AI=1`, `MALSCOPE_CONFIG`, `MALSCOPE_LOG_FORMAT`.
