## What and why

<!-- Short description. Link the issue (Fixes #123). -->

## Checklist

- [ ] `python -m pytest -q` passes
- [ ] `ruff check src tests tools`, `black --check src tests tools`, `mypy --strict src/malscope` are clean
- [ ] `python tools/seclint.py src` reports 0 errors (no `eval`, `pickle`, `subprocess`, `extractall` ...)
- [ ] New/changed check: catalog entry updated (`docs/design/02_CHECK_CATALOG.md`), `python tools/catalog_sync.py` is clean, positive + negative tests added, module docstring has ID / why / severity rationale / FP note
- [ ] Test samples are **harmless** and generated in code (no real malware, `.invalid` domains, documentation IP ranges)
- [ ] Scoring change: `weights.toml` version bumped and calibration gate (`tests/integration/test_review_regressions.py`) still passes
- [ ] User-facing change: `CHANGELOG.md` and docs updated
