"""Shared helpers for WP-4 check tests (model-level contexts and assertions)."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from malscope.core.check import CheckOutcome
from malscope.core.context import ArtifactFeatures, CheckContext, ScanSettings
from malscope.core.enums import CheckStatus, LocationKind, Severity
from malscope.core.filetypes import GROUPS, FileType
from malscope.core.modelkeys import SCRIPT, TEXT, ModelKey
from malscope.core.models import ChildSummary, ExtractionRecord, Location
from malscope.core.parsed import ScriptModel, TextView
from malscope.testing import make_check_context


def text_ctx(
    real_type: FileType,
    text: str,
    *,
    normalized: str | None = None,
    name: str = "sample.bin",
    data: bytes = b"",
    children: tuple[ChildSummary, ...] = (),
    settings: ScanSettings | None = None,
    features: ArtifactFeatures | None = None,
    extra: dict[ModelKey[Any], Any] | None = None,
) -> CheckContext:
    """Context with TEXT (and SCRIPT for script types) models built from ``text``."""
    models: dict[ModelKey[Any], Any] = {TEXT: TextView(text=text)}
    if real_type in GROUPS["script_group"]:
        models[SCRIPT] = ScriptModel(
            language=real_type,
            raw_text=text,
            normalized_text=text if normalized is None else normalized,
            line_count=text.count("\n") + 1,
            language_confidence="high",
        )
    models.update(extra or {})
    return make_check_context(
        real_type,
        data,
        name=name,
        models=models,
        children=children,
        settings=settings,
        features=features,
    )


def child(
    real_type: FileType,
    *,
    name: str = "child.bin",
    decode: tuple[str, ...] = (),
    kind: LocationKind = LocationKind.DECODED_BLOB,
    aid: str = "A-0002",
    password: str | None = None,
) -> ChildSummary:
    """Child summary with an extraction record."""
    return ChildSummary(
        artifact_id=aid,
        sha256="0" * 64,
        real_type=real_type,
        size=10,
        name_display=name,
        extraction=ExtractionRecord(
            extractor="test",
            extractor_version="1",
            location=Location(kind=kind),
            decode_chain=decode,
            password_used=password,
        ),
    )


def severity(fn: Callable[..., CheckOutcome], out: CheckOutcome) -> Severity:
    """Effective severity of a hit (draft override or spec default)."""
    assert out.status is CheckStatus.HIT, out
    spec = fn.__malscope_spec__  # type: ignore[attr-defined]
    draft = out.drafts[0]
    if draft.severity is not None:
        assert draft.severity_reason, "severity change needs a reason"
        assert draft.severity is not spec.default_severity
    return draft.severity or spec.default_severity


def check_outcome(
    fn: Callable[..., CheckOutcome], ctx: CheckContext, expected: Severity | None
) -> CheckOutcome:
    """Run ``fn``; ``expected=None`` means ``passed``; otherwise hit with that severity."""
    out = fn(ctx)
    if expected is None:
        assert out.status is CheckStatus.PASSED, out
    else:
        assert severity(fn, out) is expected
        for ev in out.drafts[0].evidence:
            assert ev.value
    return out


def analyzed_ctx(
    real_type: FileType,
    data: bytes,
    keys: tuple[ModelKey[Any], ...],
    *,
    name: str = "sample.bin",
    children: tuple[ChildSummary, ...] = (),
) -> CheckContext:
    """Byte-level context: run the real WP-2 analyzers for ``keys`` on ``data``."""
    import malscope.analyzers  # noqa: F401 - registers analyzers
    from malscope.analyzers import ole, ooxml, rtf, script, text  # noqa: F401
    from malscope.analyzers.base import ANALYZERS, AnalyzerInput
    from malscope.core.context import ByteView
    from malscope.safety.limits import Budget, Limits
    from malscope.testing import make_artifact

    art = make_artifact(real_type, data, name=name)
    models: dict[ModelKey[Any], Any] = {}
    for key in keys:
        spec = ANALYZERS.get(key.name)
        lim = Limits()
        models[key] = spec.fn(AnalyzerInput(art, ByteView(data), lim, Budget(lim)))
    return make_check_context(real_type, data, name=name, models=models, children=children)
