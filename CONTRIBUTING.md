# Contributing to malscope

Issues and pull requests are welcome. The most valuable contributions are **new checks**, **false-positive / false-negative reports with a harmless reproduction**, and **new file-format parsers**.

> Detailed developer guides:
> [`docs/dev/writing-a-check.md`](docs/dev/writing-a-check.md) (writing a check),
> [`docs/dev/writing-a-parser.md`](docs/dev/writing-a-parser.md) (writing a parser),
> [`docs/dev/fixture-builders.md`](docs/dev/fixture-builders.md) (building harmless test samples).
> Code, docstrings, CLI/report output, documentation and commit messages are in English.

## Ground rules

1. **No live malware in the repository, issues or PRs.** Test samples are generated in code by `tests/fixtures/builders` and are inert: marker strings or EICAR instead of payloads, `.invalid` domains, RFC 5737 documentation IPs.
2. **Never execute the sample.** No `eval`/`exec`, `pickle`/`marshal`, `subprocess`, `os.system`, `yaml.load`, `extractall`. `python tools/seclint.py src` enforces this; run it before every commit.
3. **Checks don't parse.** A check reads the parsed model from its context (`ctx.model(...)`); parsing belongs in `src/malscope/analyzers`, extraction in `src/malscope/extractors`, always through the bounded helpers in `src/malscope/safety`.
4. **Explainable findings.** Every check module docstring states its catalog ID, what it detects, why it matters, its severity rationale and false-positive notes; the evidence it emits says *which field, offset and value* triggered it.
5. **One observation, one finding.** If a container and its member see the same bytes, the member owns the finding (see the aggregate step in `src/malscope/pipeline/aggregate.py`).

## Development setup

```bash
git clone https://github.com/oguzpamuk/malscope.git
cd malscope
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"          # add ,full for the optional parsers / YARA / Anthropic SDK / keyring
scripts/install-hooks.sh         # secret check on every commit (staged lines) and push (all files)
```

**Never commit secrets or samples.** Keep API keys in `malscope auth login` or environment variables, never in files of the repository. Run `scripts/check-secrets.sh --status` before `git add`. Tests that need a fake key mark the line with `secret-scan: allow` (or build the value at run time); a key that was ever pushed must be revoked, not just deleted.

## Before you open a PR

```bash
python -m pytest -q                              # ~2,000 tests, fixtures generated on the fly
ruff check src tests tools && black --check src tests tools
mypy --strict src/malscope
python tools/seclint.py src                      # forbidden-API scan
python tools/catalog_sync.py                     # registered checks == catalog
scripts/check-secrets.sh --all                   # no keys, credentials or samples in tracked files
```

## Adding a check (short version)

```bash
python tools/new_check.py                        # scaffolds the module + test
```

1. Add the check to the catalog: `docs/design/02_CHECK_CATALOG.md` (ID, file types, logic, severity + rationale, ATT&CK, FP note).
2. Implement it under `src/malscope/checks/<family>/` with the `@check(...)` decorator — it is discovered automatically.
3. Add positive, negative and (for thresholds) boundary tests under `tests/checks/<family>/`.
4. If it changes scores, run the calibration gate in `tests/integration/test_review_regressions.py` and bump `src/malscope/scoring/weights.toml`'s version.

## Commit style

Short imperative subject (`Add PE-041 Rich header mismatch check`), body explaining *why*. Reference issues with `Fixes #123`.
