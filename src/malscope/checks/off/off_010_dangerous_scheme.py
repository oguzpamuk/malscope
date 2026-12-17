"""OFF-010: External relationship with a dangerous scheme (MSHTML / Follina class) (catalog 8.7).

What/why: any ``.rels`` Target (OOXML) or RTF template / object URL / field
instruction using ``mhtml:``, ``ms-msdt:``, ``search-ms:``, ``ms-officecmd:``
or ``!x-usc:``; or an external ``oleObject`` relationship whose target is
``http(s)://...html!`` (CVE-2021-40444 / CVE-2022-30190 pattern).

Severity: critical - known exploit chain structure (CL 11.2).

FP: very low.
"""

from __future__ import annotations

from malscope.checks.off import _common as oc
from malscope.checks.off import _patterns as pt
from malscope.checks.scr import _common as cm
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import LocationKind, ScoreCategory, Severity
from malscope.core.filetypes import FileType
from malscope.core.modelkeys import OOXML
from malscope.core.models import Evidence, Location


@check(
    id="OFF-010",
    slug="OFF.OOXML.DANGEROUS_SCHEME",
    title="External relationship with exploit scheme (MSHTML/Follina)",
    description=(
        "A relationship target or RTF reference uses mhtml:, ms-msdt:, search-ms:, "
        "ms-officecmd: or !x-usc:, or an external oleObject targets an http(s) '.html!' URL "
        "(CVE-2021-40444 / CVE-2022-30190). CL 4.6 D."
    ),
    recommendation="Treat as exploit attempt; block the referenced host and escalate.",
    applies_to=("ooxml", "rtf"),
    default_severity=Severity.CRITICAL,
    score_category=ScoreCategory.CAPABILITY,
    rule_ref="11.3/capability/autoexec_doc",
    dedup_key="remote_content",
    suppresses=("STR-009", "OFF-011"),
    attack=("T1203", "T1218"),
    checklist_ref="4.6 D",
)
def off_dangerous_scheme(ctx: CheckContext) -> CheckOutcome:
    """Dangerous schemes in relationships (OOXML) or RTF references."""
    evidence: list[Evidence] = []
    if ctx.real_type is FileType.OOXML:
        model = cm.require(ctx, OOXML)
        for r in model.relationships:
            target = r.target.strip()
            follina = (
                r.external
                and oc.rel_short_type(r) == "oleobject"
                and pt.FOLLINA_OLE_HTML.match(target)
            )
            if pt.DANGEROUS_SCHEME.search(target[:4096]) or follina:
                evidence.append(oc.rel_evidence(r))
    else:
        rtf = oc.rtf_model(ctx)
        refs = [("template", rtf.template or "")]
        refs += [(f"object@{o.offset}.url", u) for o in rtf.objects for u in o.urls]
        refs += [("fldinst", f) for f in rtf.field_instructions]
        for name, value in refs:
            if value and pt.DANGEROUS_SCHEME.search(value[:4096]):
                evidence.append(
                    cm.field_evidence(name, value, location=Location(kind=LocationKind.RTF_OBJECT))
                )
    return cm.outcome(evidence, default=Severity.CRITICAL)
