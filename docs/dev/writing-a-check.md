# Writing a New Check

This guide explains, step by step, how to add a new **check** to malscope. It is aimed at WP-3/WP-4 developers and outside contributors. Architectural basis: `docs/design/05_ARCHITECTURE.md` §7 (check plugin architecture), §10 (merging/suppression), §11 (counting), §19 (coding standards).

> **Golden rule:** You do **not** need to touch core files (`core/*`, `pipeline/*`, `worker/*`) to add a new check (NFR-10, AC-22). If you do, that is an interface RFC: `docs/adr/RFC-LOG.md`.

---

## 0. Core concepts (in 2 minutes)

| Concept | Meaning |
|---|---|
| **Check** | An identified rule that answers one question. E.g. "Does the PE have an RWX section?" (`PE-005`). |
| **Check ID** | `FAMILY-NNN` (ADR-01). A readable alias (`slug`) is optional: `PE.SECTION.RWX`. IDs are **never reused**. |
| **Artifact** | A unique piece of analysed content (the root file or a child extracted from it). Its identity is its SHA256. |
| **Status** | **Exactly one** status for every `(check, artifact)` pair: `passed`, `hit`, `not_applicable`, `skipped:<reason>`, `error`. |
| **Headline metric** | "N checks evaluated" = only `passed + hit`. `not_applicable`, `skipped`, `error` are shown separately (FR-19). |
| **Model** | Library-independent data parsed by an analyzer (WP-2) (`PeModel`, `OleModel`, `TextView`…). Checks **do not parse** (ADR-14). |

At run time a check runs **in an isolated worker process** (spawned, no network, rlimited). Correlation (CMB) checks run in the orchestrator and see only findings.

---

## 1. Add the catalog entry

1. Add the check to the right family in `docs/design/02_CHECK_CATALOG.md`. The heading format is **exactly** this (tools read this line):

   ```markdown
   #### PE-041 — Rich header does not match the linker
   `Type:` pe_group · `Sev.:` low · `Cat.:` structure · `ATT&CK:` T1036 · `Lib:` stdlib · `Priority:` MVP · `CL:` 4.1
   - **Logic:** ...
   - **Rationale:** ...
   - **FP:** ...
   ```

2. The ID is the **next free** number of the family.
3. The **first word** of the `Sev.:` field is the base severity (`info|low|medium|high|critical`). Escalation conditions go on the same line as `→ high: ...`.

## 2. Generate the skeleton

```bash
cd malscope
python tools/new_check.py PE-041 \
    --name rich_mismatch --slug PE.RICH.MISMATCH \
    --title "Rich header does not match the linker" \
    --applies-to pe_group --models PE \
    --severity low --category structure --kl 4.1
```

Output:

```
created src/malscope/checks/pe/pe_041_rich_mismatch.py
created tests/checks/pe/test_pe_041.py
```

- For a correlation check use an ID of the form `CMB-0NN`; the files are created under `src/malscope/correlation/` and `tests/correlation/`.
- The tool does not overwrite an existing file (`--force` is required). `--dry-run` only prints.
- The generated code imports immediately, is clean under `ruff`/`black`/`mypy --strict`, and returns `passed` until the TODOs are filled in. The generated tests contain `pytest.skip("TODO…")`: **do not open a PR without replacing them with real tests.**

## 3. Fill in the spec

```python
@check(
    id="PE-041",
    slug="PE.RICH.MISMATCH",
    title="Rich header does not match the linker",      # English, contains NO sample data
    description="... CL 4.1.",                          # English rationale + CL reference
    recommendation="Compare with known toolchains; ...",
    applies_to=("pe_group",),                           # "*", group, type ID, "!exclude"
    default_severity=Severity.LOW,
    score_category=ScoreCategory.STRUCTURE,
    checklist_ref="4.1",
    models=(PE,),                                       # resolved by the engine before run()
    requires=(),                                        # optional packages (deps.OPTIONAL_PACKAGES)
    dedup_key="toolchain_anomaly",                      # score dedup group (CAT 9.3)
    suppresses=(),                                      # generic checks it suppresses (CAT 5.3)
    params={"min_entries": 2},                          # thresholds that config can override
)
```

Important fields:

| Field | When | Engine behaviour |
|---|---|---|
| `applies_to` | Always | Not called if the type does not match → `not_applicable`. An unknown token fails at import time. |
| `root_only=True` | Chain-scoped CMB | `not_applicable` on artifacts other than the root. |
| `requires` | When the check **itself** needs an optional package (e.g. `yara-python`) | Without the package: `skipped:missing_dependency`, `detail` = package name. Do not list `pefile`/`olefile` (ADR-22: a stdlib backend exists). |
| `models` | When you use a parsed model | If the model cannot be produced: parse error → `skipped:parse_failed`, missing dependency → `skipped:missing_dependency`, encrypted → `skipped:encrypted`, limit → `skipped:limit_reached/timeout`. |
| `timeout_s` | Only when really needed | Default 10 s. If exceeded: `skipped:timeout` and the worker is restarted. |
| `suppresses` | When a specific check reports the same observation as a generic one | The **same evidence value** on the same artifact is removed from the generic finding; if no evidence is left, the generic finding is marked `suppressed_by` (not counted/scored; status stays `hit`). |

## 4. Choose the model you need

- If the field you need does not exist in `src/malscope/core/parsed.py`, **do not parse in the check**. Ask WP-2 for the field (a backward-compatible addition, one line in `RFC-LOG.md`).
- As a stop-gap, reading only headers/fixed offsets via `ctx.data` (`ByteView`) is acceptable: `ctx.data.head(64)`, `ctx.data.read(off, n)`. Do not trust length fields in headers: `min(declared, remaining, limit)`.
- For optional enrichment use `ctx.try_model(KEY)` (`None` if there is no model; no error).

## 5. Register patterns (regex)

**Every** regex applied to sample data is defined with an ID in the `safety.regexes.PATTERNS` registry (SEC-16). Do not use `re.compile` in check code (`tools/seclint.py` warns with SL012).

```python
# src/malscope/checks/scr/_patterns.py
from malscope.safety.regexes import PATTERNS

PATTERNS.register(
    "PS_DL_01",
    r"(?:downloadstring|downloadfile)\s{0,8}\(",
    prefilter=("download",),          # cheap pre-filter: the regex does not run if the window lacks this text
)
PATTERNS.register_keywords("LOLBINS", ["cmd", "powershell", "mshta", "rundll32"])
```

Rules:

- The default flag is `re.IGNORECASE` (catalog rule). Use `flags=0` for case-sensitive matching.
- **Unbounded quantifiers are forbidden:** use bounded repetition such as `{0,64}`, `{1,253}` instead of `*`, `+`, `{n,}`. The longest possible match may not exceed 4096 characters; otherwise you get `PatternDefinitionError` at registration.
- Searching is always windowed and budgeted:

  ```python
  for offset, match in ctx.patterns.search_text("PS_DL_01", text, ctx.budget):
      ...
  ```

  `search_lines` works with 16 KB per line. Inside a check, `PATTERNS.first(...)` returns a single match.
- For evidence you want in the IOC list (FR-40), give the `pattern_id` as `ioc.<kind>` (e.g. `ioc.url`) or `IOC_<KIND>_NN` (e.g. `IOC_URL_01`). Kinds: `url, domain, ipv4, ipv6, email, hash, path, registry, mutex`.
- ReDoS test (ST-30): `tests/unit/pipeline/test_regexes.py::test_st30_every_registered_pattern_in_process` measures every registered pattern in-process with worst-case inputs of up to 1 MB. Aim for `PATTERNS.probe("PS_DL_01")` < 0.1 s for your own family.

## 6. Write the `run(ctx)` function

```python
"""PE-041: Rich header does not match the linker (catalog 8.3).

Why it matters: a forged Rich header hides the real toolchain (CL 4.1).
Severity rationale: low - toolchain differences alone are weak signals.
False positives: medium - some legitimate post-link tools rewrite headers.
"""

from __future__ import annotations

from malscope.core import CheckContext, CheckOutcome, Evidence, FindingDraft, check
from malscope.core.enums import EvidenceForm, EvidenceKind, ScoreCategory, Severity
from malscope.core.modelkeys import PE


@check(id="PE-041", ..., models=(PE,), params={"min_entries": 2})
def pe_rich_mismatch(ctx: CheckContext) -> CheckOutcome:
    """Flag Rich entries whose product ids contradict the linker version."""
    pe = ctx.model(PE)
    if pe.rich_header is None:
        return CheckOutcome.not_applicable("no Rich header")      # dynamic non-applicability
    min_entries = ctx.param("min_entries", 2)                     # overridable via config
    evidence: list[Evidence] = []
    for prod_id, build, count in pe.rich_header:
        ctx.budget.check()                                         # REQUIRED in long loops
        if _contradicts(prod_id, pe.linker_major):
            evidence.append(
                Evidence(
                    form=EvidenceForm.FIELD,
                    value=f"prod_id={prod_id} build={build} count={count}",
                    kind=EvidenceKind.STATIC_STRUCTURE,
                )
            )
    if len(evidence) < min_entries:
        return CheckOutcome.passed()
    return CheckOutcome.hit(FindingDraft(evidence=tuple(evidence)))
```

Rules and tips:

1. **One draft, many evidence items** (ADR-02): all matches on the same artifact become separate `Evidence` items in **one** `FindingDraft`. The engine merges evidence with the same `(form, normalised value)`, counts `occurrences` and keeps at most 20 evidence items per finding.
2. **Severity escalation:** write `FindingDraft(severity=Severity.HIGH, severity_reason="RWX section contains the entry point")` and mark the triggering evidence with `raises_severity=True`. If `severity` differs from the default, `severity_reason` is **required**; otherwise the engine turns the result into `error: invalid_outcome`.
3. **Expected states are reported via the return value:** `CheckOutcome.passed()`, `.hit(...)`, `.from_drafts(...)`, `.skipped(SkipReason.ENCRYPTED, "vba project locked")`, `.not_applicable("resource-only DLL")`. Deep helper functions may also `raise SkipCheck(SkipReason.X, "...")`.
4. **Exception = error:** unexpected exceptions become `error` in the engine (`"<Type>: <truncated message>"`); other checks keep running (FR-20). Still, never swallow an error on purpose: a swallowed error looks like "no finding" (SEC-17).
5. **Secondary metrics:** `CheckOutcome.passed(patterns_evaluated=42)` or `CheckOutcome.hit(draft, yara_rules_evaluated=50)`. These do not change the headline metric (CAT K3/K8).
6. **Sample data goes only into `Evidence.value`.** `title`, `description`, `recommendation`, `severity_reason` and `detail` are fixed English text (SEC-51). Do not sanitise values; that happens at render time.
7. **Forbidden:** file system, network, `subprocess`, `eval/exec`, `pickle`, `re.compile`, `print`, global state. For logging: `ctx.log.debug("entry %s", for_log(value))` (sample text is never a format string).
8. **Shared features:** `ctx.features.installer`, `.signed`, `.decoded_children_types`, `.ancestor_types`, `.container_depth`, `.parse_errors`, `.limit_events`, `.type_pack_available`; children: `ctx.children`. These are independent of check order; logic that depends on another check's **finding** is written as a CMB.

### Correlation (CMB) check

```python
@check(id="CMB-011", title="...", scope=CheckScope.CORRELATION, root_only=True,
       applies_to=("*",), default_severity=Severity.CRITICAL,
       score_category=ScoreCategory.DELIVERY, checklist_ref="4.11", ...)
def cmb_lnk_in_iso(ctx: CorrelationContext) -> CheckOutcome:
    lnk = ctx.active("LNK-001", artifact_ids=ctx.subtree())   # unsuppressed findings
    support = ctx.active("ARC-006", artifact_ids=ctx.subtree())
    if lnk and support:
        return CheckOutcome.hit(ctx.cite(*lnk, *support))      # evidence: finding_ref
    return CheckOutcome.passed()
```

CMBs see no bytes, cannot take `models`/`requires` and do not see each other's findings. `finding_ref` evidence is translated into `F-xxxx` IDs in the report.

## 7. Write the tests (required: at least one positive + one negative)

**Model level (fast, no dependencies):**

```python
from malscope.core.enums import CheckStatus, Severity
from malscope.core.filetypes import FileType
from malscope.core.modelkeys import PE
from malscope.core.parsed import PeModel
from malscope.testing import make_check_context
from malscope.checks.pe.pe_041_rich_mismatch import pe_rich_mismatch


def _pe(**kw) -> PeModel:
    base = dict(machine=0x14C, is_64bit=False, is_dll=False, is_driver=False, subsystem=2,
                timestamp=0, entry_point_rva=0x1000, image_base=0x400000,
                dll_characteristics=0, checksum=0, computed_checksum=None, sections=(),
                imports=(), exports=(), resources=(), overlay_offset=None, overlay_size=0,
                has_tls_callbacks=False)
    return PeModel(**{**base, **kw})


def test_pe_041_positive() -> None:
    ctx = make_check_context(FileType.PE_EXE, check_id="PE-041",
                             models={PE: _pe(rich_header=((0x104, 30729, 3), (0x105, 30729, 1)))})
    out = pe_rich_mismatch(ctx)
    assert out.status is CheckStatus.HIT
    assert out.drafts[0].evidence[0].value.startswith("prod_id=")


def test_pe_041_negative() -> None:
    ctx = make_check_context(FileType.PE_EXE, check_id="PE-041", models={PE: _pe()})
    assert pe_rich_mismatch(ctx).status is CheckStatus.NOT_APPLICABLE
```

- For threshold checks, test **one below and one above** the threshold; for a config override use `make_check_context(..., settings=ScanSettings(params={"PE-041": {"min_entries": 1}}))`.
- Model failure scenario: do not call the check directly with `make_check_context(..., failures={PE: ParseFailed("pe", "bad")})`; the engine handles that case (`tests/unit/pipeline/test_engine.py`).
- **Byte level:** generate synthetic, harmless files with `tests/fixtures/builders/` (WP-2) (EICAR / `MALSCOPE-TEST-PAYLOAD`, `.invalid` domains, RFC 5737 IPs). Real malware **never** enters the repository.

## 8. Local verification (quality gate)

```bash
cd malscope
python -m pytest -q tests/checks/pe/test_pe_041.py
ruff check src/malscope/checks/pe/pe_041_rich_mismatch.py tests/checks/pe/test_pe_041.py
black --check src/malscope/checks/pe/pe_041_rich_mismatch.py tests/checks/pe/test_pe_041.py
mypy --strict src/malscope/checks/pe/pe_041_rich_mismatch.py
python tools/seclint.py src/malscope/checks/pe          # forbidden-API scan (exit 1 = findings)
python tools/catalog_sync.py --allow-missing            # registry ↔ catalog (ID, priority, severity, CL)
```

`catalog_sync` reports: MVP checks in the catalog that are not registered (**missing**), registered checks not in the catalog (**extra**), priority/severity/CL mismatches and import errors. Without `--allow-missing`, a missing check is also an error (end-of-MVP gate).

To try it end to end (a real scan in the worker):

```python
from malscope.pipeline.orchestrator import scan
from malscope.pipeline.summary import headline_text, summarize

if __name__ == "__main__":            # required for the spawned worker
    report = scan("sample.bin")
    print(headline_text(summarize(report)))
```

Example output:

```
118 checks evaluated on 4 artifacts (passed 109 · hit 9).
not_applicable 658 · skipped 2 (missing_dependency 2: yara-python) · error 0 · coverage 98.3%
9 findings (excluding 1 suppressed): 1 critical, 3 high, 2 medium, 1 low, 2 info.
```

The counting invariant is verified automatically on every scan: `passed + hit + not_applicable + skipped + error = registered_checks × artifacts` (AC-06). Your new check increases these numbers by **exactly one unit**, regardless of how many patterns it contains (CAT K1).

## 9. PR checklist

- [ ] Catalog entry + check module + tests **in the same PR**.
- [ ] Module docstring: `"""<ID>: <title> (catalog x.y)."""` + why it matters, severity rationale, FP note.
- [ ] Positive and negative test (boundary tests for threshold checks); no `pytest.skip` left.
- [ ] Regexes are in the `PATTERNS` registry with bounded quantifiers; no inline `re.compile`.
- [ ] `ctx.budget.check()` in long loops.
- [ ] No sample data in the title/description; `severity_reason` present on escalation.
- [ ] `ruff`, `black --check`, `mypy --strict`, `seclint`, `catalog_sync` are clean.
- [ ] No changes to core files (if any: RFC + `RFC-LOG.md`).

## FAQ

**My check sometimes does not run at all; the status is `skipped:parse_failed`.** The analyzer that produces the model could not parse this artifact. That is not your fault; it also produces a GEN-012 "corrupt file" finding. If you use the model optionally via `ctx.try_model`, do not list it in `models=`.

**Should I return `not_applicable` or `passed`?** If the question is meaningless for this artifact (e.g. there is no Rich header), `not_applicable`; if the question is meaningful but the answer is "no", `passed`.

**A generic STR check also finds the same observation.** Add `suppresses=("STR-011",)` to your specific check; the same evidence value is removed from the generic finding and nothing is double counted.

**My check needs to look at the result of another check.** That is a CMB check (`correlation/`), not an artifact check. Artifact checks never read each other's findings; that is why execution order does not change the result (FR-21).
