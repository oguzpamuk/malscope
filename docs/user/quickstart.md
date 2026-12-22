# Quick Start

## 1. Scan a single file (without AI)

```bash
malscope scan suspicious.zip --no-ai
```

The console shows: the target and its SHA256, the real file type, the artifact tree (archive > ISO > LNK and so on), check counts, a findings table sorted by severity, the score line and warnings. The **Summary** line at the top gives the state at a glance:

```
50 checks run (not applicable 121, skipped 1, error 0) · 3 findings (critical 0, high 0, medium 2, low 0, info 1) · no AI score (disabled: --no-ai) · deterministic score 13/100 · final score 13/100
```

How to read this line is explained in [reading-reports.md](reading-reports.md).

## 2. Write reports to files

```bash
malscope scan suspicious.zip --json report.json --md report.md --html report.html
```

- `--json`: complete machine-readable report (schema: `docs/schema/report.schema.json`).
- `--md` / `--html`: human-readable report. The HTML is a single file with no scripts and no external resources.
- If you use a flag without a path (`--json`), the report is written as `<sha256>.json` under `--out-dir` (default `./malscope-reports`). This path is resolved **against the working directory**: if you run from inside a git repository or the directory you are scanning, pass another directory with `-o` (malscope warns if the report directory is inside a scanned directory). Details: [cli-reference.md](cli-reference.md#report-directory).
- If you give no format flag at all, `report.formats` from the configuration is used (default: console + JSON).

## 3. Scan a directory

```bash
malscope scan ./samples --json ./reports -o ./reports --jobs 4
```

When scanning a directory or several targets, the value of `--json/--md/--html` is a **directory**; `<sha256>.<ext>` is produced for each file. In addition, `summary.json` is written and the console shows a summary table sorted by final score (descending). Symbolic links are not followed by default.

## 4. Enable AI scoring

```bash
malscope auth login                   # hidden prompt; stored in the OS keychain (or set MALSCOPE_AI_API_KEY)
malscope scan suspicious.zip --json report.json
```

AI is on by default but runs **only when a key is present**. Without a key malscope prints a warning and uses the deterministic score. Details and privacy: [ai-and-privacy.md](ai-and-privacy.md).

To try it in an environment without network access, use `--ai-provider mock` (no model is called; it only demonstrates the flow).

## 5. Thresholds for CI/automation

```bash
malscope scan file.docm --no-ai -q --json out.json --fail-on high
echo $?    # 10 => at least one (unsuppressed) high or critical finding; 2 => no scannable target; 3 => a target could not be analysed
```

## 6. Which checks exist?

```bash
malscope checks list                 # all checks: ID, severity, family, category, types
malscope checks list --family PE     # PE family only
malscope checks list --type lnk      # checks applicable to LNK
malscope checks show PE-005          # details of one check (points source, dedup group, ATT&CK ...)
```
