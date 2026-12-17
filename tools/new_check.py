#!/usr/bin/env python3
"""new_check: generate a check module + its test skeleton (05_ARCHITECTURE 7.7, NFR-10/12).

Usage::

    python tools/new_check.py PE-041 --name rich_hash_anomaly --slug PE.RICH.ANOMALY \\
        --title "Rich header anomaly" --applies-to pe_group --models PE \\
        --severity medium --category structure --kl 4.1
    python tools/new_check.py CMB-011 --name lnk_iso_chain --title "..."   # correlation check

Writes ``src/malscope/checks/<fam>/<fam>_<nnn>_<name>.py`` and
``tests/checks/<fam>/test_<fam>_<nnn>.py`` (CMB: ``src/malscope/correlation/`` and
``tests/correlation/``). Never overwrites without ``--force``. The generated code
is valid, registered and returns ``passed`` until you implement it.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ID_RE = re.compile(r"\A([A-Z]{2,4})-(\d{3})\Z")
NAME_RE = re.compile(r"\A[a-z][a-z0-9_]{1,40}\Z")
SLUG_RE = re.compile(r"\A[A-Z][A-Z0-9]*(?:\.[A-Z0-9_]+){1,4}\Z")
SEVERITIES = ("info", "low", "medium", "high", "critical")
CATEGORIES = ("delivery", "structure", "capability", "signature", "meta")
MODEL_KEYS = (
    "TEXT",
    "SCRIPT",
    "PE",
    "DOTNET",
    "ELF",
    "OLE",
    "OOXML",
    "RTF",
    "PDF",
    "LNK",
    "ARCHIVE",
    "HTML",
)

ARTIFACT_TEMPLATE = '''"""{cid}: {title} (catalog {kl}).

Why it matters: TODO - one or two sentences from the catalog "Rationale".
Severity rationale: TODO - why the base severity is ``{severity}`` (catalog "Krit.").
False positives: TODO - catalog "FP" note.
"""

from __future__ import annotations

from malscope.core import CheckContext, CheckOutcome, Evidence, FindingDraft, check
from malscope.core.enums import ScoreCategory, Severity
{model_import}

@check(
    id="{cid}",{slug_line}
    title="{title}",
    description="TODO: English rationale of the check. CL {kl}.",
    recommendation="TODO: next step for the analyst.",
    applies_to=({applies},),
    default_severity=Severity.{severity_upper},
    score_category=ScoreCategory.{category_upper},
    checklist_ref="{kl}",
    models=({models}),
)
def {func}(ctx: CheckContext) -> CheckOutcome:
    """TODO: one-line summary of the detection logic."""
{body}
'''

ARTIFACT_BODY_MODEL = """    model = ctx.model({first_model})
    evidence: list[Evidence] = []
    # TODO: inspect `model`; append Evidence(...) for every match; call ctx.budget.check()
    # inside long loops. Never parse bytes here (ADR-14); never put sample text in titles.
    del model
    if not evidence:
        return CheckOutcome.passed()
    return CheckOutcome.hit(FindingDraft(evidence=tuple(evidence)))"""

ARTIFACT_BODY_PLAIN = """    evidence: list[Evidence] = []
    # TODO: use ctx.features / ctx.children / ctx.patterns; append Evidence(...) per match,
    # e.g. Evidence(EvidenceForm.STRING, value) (import EvidenceForm from core.enums)
    if not evidence:
        return CheckOutcome.passed()
    return CheckOutcome.hit(FindingDraft(evidence=tuple(evidence)))"""

CMB_TEMPLATE = '''"""{cid}: {title} (catalog {kl}).

Why it matters: TODO. Severity rationale: TODO. False positives: TODO.
Correlation check: reads only findings (ADR-12), never bytes.
"""

from __future__ import annotations

from malscope.core import CheckOutcome, CorrelationContext, check
from malscope.core.enums import CheckScope, ScoreCategory, Severity


@check(
    id="{cid}",{slug_line}
    title="{title}",
    description="TODO: English rationale. CL {kl}.",
    recommendation="TODO: next step for the analyst.",
    applies_to=({applies},),
    root_only=True,
    scope=CheckScope.CORRELATION,
    default_severity=Severity.{severity_upper},
    score_category=ScoreCategory.{category_upper},
    checklist_ref="{kl}",
)
def {func}(ctx: CorrelationContext) -> CheckOutcome:
    """TODO: describe the combination of findings."""
    support = ctx.active("TODO-001", artifact_ids=ctx.subtree())
    if not support:
        return CheckOutcome.passed()
    return CheckOutcome.hit(ctx.cite(*support))
'''

ARTIFACT_TEST = '''"""Tests for {cid} (positive + negative are mandatory, NFR-15).

Replace both ``pytest.skip`` calls: model-level tests build the parsed model by hand
(``make_check_context(..., models={{PE: PeModel(...)}})``), byte-level tests use
``tests/fixtures/builders``.
"""

from __future__ import annotations

import pytest

from malscope.{pkg}.{module} import {func}
from malscope.core.enums import CheckStatus
from malscope.core.filetypes import FileType
from malscope.testing import make_check_context


def test_{lower}_registered() -> None:
    assert {func}.__malscope_spec__.id == "{cid}"


def test_{lower}_negative() -> None:
    pytest.skip("TODO: benign model/fixture -> CheckStatus.PASSED")
    ctx = make_check_context(FileType.{test_type}, check_id="{cid}")
    assert {func}(ctx).status is CheckStatus.PASSED


def test_{lower}_positive() -> None:
    pytest.skip("TODO: triggering model/fixture -> CheckStatus.HIT with evidence")
    ctx = make_check_context(FileType.{test_type}, check_id="{cid}")
    assert {func}(ctx).status is CheckStatus.HIT
'''

CMB_TEST = '''"""Tests for {cid} (full combination + "one condition missing" negative)."""

from __future__ import annotations

import pytest

from malscope.{pkg}.{module} import {func}


def test_{lower}_registered() -> None:
    assert {func}.__malscope_spec__.id == "{cid}"


def test_{lower}_positive() -> None:
    pytest.skip("TODO: CorrelationContext with ProvisionalFinding objects -> HIT")


def test_{lower}_one_condition_missing() -> None:
    pytest.skip("TODO: same context without one supporting finding -> PASSED")
'''

TYPE_FOR_TOKEN = {
    "pe_group": "PE_EXE",
    "office": "OOXML",
    "archive": "ZIP",
    "*": "TEXT",
    "script_group": "PS1",
    "markup": "HTML",
    "diskimage": "ISO",
    "winshortcut": "URL",
}


def build(args: argparse.Namespace) -> dict[Path, str]:
    m = ID_RE.match(args.id)
    if not m:
        raise SystemExit(f"invalid check id {args.id!r} (expected FAM-NNN)")
    if not NAME_RE.match(args.name):
        raise SystemExit("--name must be snake_case (a-z, 0-9, _)")
    if args.slug and not SLUG_RE.match(args.slug):
        raise SystemExit("--slug must look like PE.SECTION.RWX")
    models = [x.strip().upper() for x in args.models.split(",") if x.strip()] if args.models else []
    if any(x not in MODEL_KEYS for x in models):
        raise SystemExit(f"--models must be among {MODEL_KEYS}")
    fam, num = m.group(1).lower(), m.group(2)
    is_cmb = fam == "cmb"
    func = f"{fam}_{args.name}"
    module = f"{fam}_{num}_{args.name}"
    applies = ", ".join(f'"{t.strip()}"' for t in args.applies_to.split(","))
    first = args.applies_to.split(",")[0].strip()
    fields = {
        "cid": args.id,
        "title": args.title.replace('"', "'"),
        "kl": args.kl,
        "func": func,
        "severity": args.severity,
        "severity_upper": args.severity.upper(),
        "category_upper": args.category.upper(),
        "applies": applies,
        "slug_line": f'\n    slug="{args.slug}",' if args.slug else "",
        "models": ", ".join(models),
        "model_import": (
            f"from malscope.core.modelkeys import {', '.join(models)}\n" if models else ""
        ),
        "lower": f"{fam}_{num}",
        "module": module,
        "pkg": "correlation" if is_cmb else f"checks.{fam}",
        "test_type": TYPE_FOR_TOKEN.get(first, first.upper()),
        "model_arg": "",
    }
    if len(models) == 1:
        fields["models"] = f"{models[0]},"
    out: dict[Path, str] = {}
    if is_cmb:
        out[ROOT / "src/malscope/correlation" / f"{module}.py"] = CMB_TEMPLATE.format(**fields)
        out[ROOT / "tests/correlation" / f"test_cmb_{num}.py"] = CMB_TEST.format(**fields)
        return out
    body = ARTIFACT_BODY_MODEL.format(first_model=models[0]) if models else ARTIFACT_BODY_PLAIN
    source = ARTIFACT_TEMPLATE.format(**fields, body=body)
    pkg_dir = ROOT / "src/malscope/checks" / fam
    out[pkg_dir / f"{module}.py"] = source
    if not (pkg_dir / "__init__.py").exists():
        out[pkg_dir / "__init__.py"] = f'"""{fam.upper()} family checks."""\n'
    out[ROOT / "tests/checks" / fam / f"test_{fam}_{num}.py"] = ARTIFACT_TEST.format(**fields)
    return out


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="generate a check + test skeleton")
    parser.add_argument("id", help="catalog id, e.g. PE-041")
    parser.add_argument("--name", required=True, help="snake_case short name")
    parser.add_argument("--title", required=True, help="English title (<= 120 chars)")
    parser.add_argument("--slug", default=None)
    parser.add_argument("--applies-to", default="*", help="comma separated type tokens")
    parser.add_argument("--severity", choices=SEVERITIES, default="medium")
    parser.add_argument("--category", choices=CATEGORIES, default="structure")
    parser.add_argument("--kl", default="TODO")
    parser.add_argument("--models", default="", help="comma separated ModelKey names (PE,TEXT)")
    parser.add_argument("--root", type=Path, default=None, help="output root (tests)")
    parser.add_argument("--force", action="store_true")
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args(argv)
    if args.root is not None:
        global ROOT
        ROOT = args.root
    files = build(args)
    existing = [p for p in files if p.exists() and p.name != "__init__.py"]
    if existing and not args.force:
        print("refusing to overwrite: " + ", ".join(str(p) for p in existing), file=sys.stderr)
        return 1
    for path, text in files.items():
        if args.dry_run:
            print(f"--- {path}\n{text}")
            continue
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        print(f"created {path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
