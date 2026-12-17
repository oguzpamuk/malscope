r"""SCR-020: WSF / SCT remote script source or scriptlet registration (catalog 8.12).

What/why: ``<script src="http(s):...|\\\\host...">`` (remote code), a
``<scriptlet>`` with ``<registration progid=...>`` (Squiblydoo / regsvr32 proxy
execution) and, in WSF, >= 2 different ``language=`` values (language mixing).
In ``html`` a remote ``src`` only counts with ``language="VBScript|JScript"``
on the same tag (external ``src`` is normal on web pages).

Severity: high - remote code loading / proxy execution.

FP: low.
"""

from __future__ import annotations

from malscope.checks.scr import _common as cm
from malscope.checks.scr import _patterns as pt
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import ScoreCategory, Severity
from malscope.core.filetypes import FileType
from malscope.core.modelkeys import TEXT

_TAG_END = 2048


@check(
    id="SCR-020",
    slug="SCR.WSF.REMOTE_SCRIPTLET",
    title="WSF/SCT remote script source or scriptlet registration",
    description=(
        "The file loads script code from a remote URL/UNC (script src) or registers a "
        "scriptlet (scriptlet + registration progid, Squiblydoo); mixed WSF languages are "
        "reported too. CL 4.5 (WSF/SCT)."
    ),
    recommendation=(
        "Collect the remote script URL; treat regsvr32/scriptlet use as proxy execution."
    ),
    applies_to=("wsf", "sct", "html", "hta"),
    default_severity=Severity.HIGH,
    score_category=ScoreCategory.CAPABILITY,
    rule_ref="11.3/capability/download_cradle",
    dedup_key="remote_content",
    attack=("T1218.010", "T1105"),
    models=(TEXT,),
    checklist_ref="4.5 (WSF/SCT)",
)
def scr_remote_scriptlet(ctx: CheckContext) -> CheckOutcome:
    """Remote script src, scriptlet registration and WSF language mixing."""
    text = cm.bounded(ctx.model(TEXT).text)
    matches: list[cm.Match] = []
    for m in pt.REMOTE_SCRIPT_SRC.finditer(text):
        tag = text[m.start() : text.find(">", m.start(), m.start() + _TAG_END) + 1 or m.end()]
        if ctx.real_type is FileType.HTML and not pt.WSH_LANGUAGE.search(tag):
            continue
        matches.append(cm.Match("SCR_REMOTE_SRC", m.group(0), m.start()))
    sct, reg = pt.SCRIPTLET.search(text), pt.REGISTRATION.search(text)
    if sct and reg:
        matches.append(cm.Match("SCR_SCRIPTLET_REG", reg.group(0), reg.start()))
    evidence = [cm.match_evidence(ctx, m, text) for m in cm.dedupe(matches)]
    if ctx.real_type is FileType.WSF and evidence:
        langs = sorted({m.group("lang").lower() for m in pt.SCRIPT_LANGUAGE.finditer(text)})
        if len(langs) >= 2:
            evidence.append(cm.metric_evidence("languages=" + ",".join(langs)))
    return cm.outcome(evidence, default=Severity.HIGH, patterns_evaluated=4)
