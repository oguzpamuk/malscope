# Team Rules (development phase)

This file contains the binding decisions the team lead made for the development phase. Where it conflicts with the design documents `docs/design/01..05`, this file wins.

## Environment constraints (first development environment — historical note)

v0.1.0 was developed in an offline environment (no PyPI access): `pefile`, `olefile`/`oletools`, `dnfile`, `LnkParse3`, `yara-python` and `anthropic` could not be installed, which led to decision ADR-22 below. Today these packages can be installed with `pip install -e ".[full]"`; the core still runs without them.

## Lead decisions

1. **Stdlib backends (ADR-22):** So that the MVP really runs everywhere, WP-2 writes **stdlib parsers** for PE and OLE/CFB. PE: DOS/NT headers, section table, data directories, imports (normal + delay-load), exports, resource tree (limited depth), TLS callbacks, debug/CodeView (PDB path), security directory (Authenticode present/absent, size, padding), overlay, Rich header, CLR header (.NET detection) and minimal .NET metadata (stream names, `#Strings`/`#US` samples, assembly name, TypeLib GUID if present). OLE: a CFB (MS-CFB) reader, stream listing and MS-OVBA decompression for VBA source. If `pefile`/`olefile` are installed they may be preferred; otherwise the stdlib backend is used and checks are not `skipped`. That is why `pefile`/`olefile` are not listed in `CheckSpec.requires`.
2. **Without the Anthropic SDK**, `AnthropicProvider` sends HTTPS requests to the Messages API with stdlib `urllib.request` (same request body). If the SDK is present it may be used.
3. **XML:** `defusedxml` is optional; without it only XML with no DTD/ENTITY is parsed with the stdlib (ADR-15 approved).
4. **7z/RAR:** header/listing only in the MVP; content is `skipped:missing_dependency`.
5. **AI default:** `ai.enabled = true`; it runs only if `MALSCOPE_AI_API_KEY` (or `ANTHROPIC_API_KEY` when `ai.allow_anthropic_env_key = true`) is present.
6. For finding merging, the ID format, `static-structure`, `moderate` and so on, the ADR summary in `docs/design/05_ARCHITECTURE.md` applies.

## File ownership (parallel work)

- Each WP writes only its own files (05_ARCHITECTURE §20.7 CODEOWNERS).
- **Frozen contracts** (`core/*`, `*/base.py`, `worker/protocol.py`, `scoring/api.py`, `config/schema.py`, `safety/limits.py`, `safety/text.py`): only **backward-compatible, additive** changes are allowed (optional field, new enum value, new `ModelKey`, new helper function). Renaming/removing is forbidden. Make the change small and targeted with the `Edit` tool (another WP may be adding to the same file at the same time; do not rewrite the whole file). Record every contract addition with one line in `docs/adr/RFC-LOG.md`.
- Do not `git commit`; the lead makes the commits.

## Quality gate (every WP, before finishing)

- `cd malscope && python -m pytest -q <your tests>` is green.
- `ruff check <your files>` and `black --check <your files>` are clean; the target for `mypy --strict <your package>` is zero errors (at the very least, add no new errors).
- Every public function/class has a docstring; every check module's docstring contains the catalog ID, why it matters, the severity rationale and the FP note.
- The forbidden API list (04_SECURITY) applies: the sample is never executed, no `eval/exec/pickle/marshal/subprocess(shell=True)/os.system/yaml.load`, archives are never unpacked to disk with `extractall`.
- Test fixtures are harmless and generated in code (no real malware; EICAR or marker text; addresses `.invalid`, documentation IP ranges).
