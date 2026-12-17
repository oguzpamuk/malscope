"""PE-039: Crypto + file enumeration + extension list (ransomware profile) (catalog 8.3).

What: (a) ``FindFirstFile`` + ``FindNextFile`` imported **and** (b) crypto
imports (``CryptEncrypt``, ``BCryptEncrypt``, ``CryptGenKey``,
``CryptImportKey``, ``BCryptGenerateSymmetricKey``) - for statically linked
crypto (Go, OpenSSL) also strings ``AES``, ``ChaCha20``, ``Salsa20``, ``RSA``,
``expand 32-byte k`` - **and** (c) a cluster of >= 20 distinct document
extensions in the text view with gaps of at most 32 characters.

Why: file-encryption capability profile (CL 6.9 CP-6).

Severity: medium; high when STR-020 ransom-note indicators (>= 2 classes in
4 KB) are also present in the text view.

FP: medium (backup and encryption software).
"""

from __future__ import annotations

from malscope.checks.gen._base import ev, finish
from malscope.checks.gen._text import Hit, hit_evidence, search_all, text_index
from malscope.checks.pe._patterns import (
    CRYPT_APIS,
    CRYPTO_STRING_RE,
    FILE_ENUM,
    RANSOM_EXT_RE,
    import_evidence,
    import_map,
    present,
)
from malscope.checks.str._common import ransom_note_hits
from malscope.core.check import CheckOutcome, check
from malscope.core.context import CheckContext
from malscope.core.enums import EvidenceForm, EvidenceKind, ScoreCategory, Severity
from malscope.core.modelkeys import PE, TEXT


def extension_cluster(hits: list[Hit], max_gap: int = 32) -> list[Hit]:
    """Largest run of extension hits with gaps <= ``max_gap`` (by distinct count)."""
    best: list[Hit] = []
    run: list[Hit] = []
    for h in hits:
        if run and h.pos - run[-1].end > max_gap:
            run = []
        run.append(h)
        if len({x.value.lower() for x in run}) > len({x.value.lower() for x in best}):
            best = list(run)
    return best


@check(
    id="PE-039",
    title="Ransomware profile: file enumeration, crypto and target extension list",
    description=(
        "File enumeration and encryption primitives occur together with a long list of "
        "document extensions, the typical ransomware capability profile (CL 6.9 CP-6)."
    ),
    recommendation="Treat as ransomware candidate; check for ransom notes and recovery inhibition.",
    applies_to=("pe_exe", "pe_dll"),
    default_severity=Severity.MEDIUM,
    score_category=ScoreCategory.CAPABILITY,
    rule_ref="11.3/capability/ransomware_logic",
    dedup_key="ransomware",
    attack=("T1486", "T1083"),
    models=(PE, TEXT),
    checklist_ref="6.9 CP-6",
    params={"min_extensions": 20},
)
def pe_ransomware_profile(ctx: CheckContext) -> CheckOutcome:
    """Hit when enumeration, crypto and an extension list co-occur."""
    pe = ctx.model(PE)
    imports = import_map(pe)
    enum = [present(imports, g) for g in FILE_ENUM]
    if not all(enum):
        return CheckOutcome.passed()
    idx = text_index(ctx.model(TEXT))
    crypto = present(imports, CRYPT_APIS)
    crypto_strings = [] if crypto else list(search_all(idx, (CRYPTO_STRING_RE,), ctx))
    if not crypto and not crypto_strings:
        return CheckOutcome.passed()
    cluster = extension_cluster(list(search_all(idx, (RANSOM_EXT_RE,), ctx)))
    distinct = {h.value.lower() for h in cluster}
    if len(distinct) < ctx.param("min_extensions", 20):
        return CheckOutcome.passed()
    notes = ransom_note_hits(idx, ctx)
    evidence = import_evidence(imports, set().union(*enum) | crypto)
    evidence += [hit_evidence(idx, h, ctx) for h in crypto_strings[:5]]
    start = idx.locate(cluster[0].pos)[0]
    evidence.append(
        ev(
            EvidenceForm.METRIC,
            f"{len(distinct)} distinct target extensions: {' '.join(sorted(distinct))[:300]}",
            kind=EvidenceKind.STATIC_STRING,
            offset=start,
        )
    )
    evidence += [hit_evidence(idx, h, ctx, raises=True) for _, h in notes[:5]]
    return finish(
        evidence,
        severity=Severity.HIGH if notes else None,
        reason="ransom-note indicators present in the same artifact" if notes else None,
    )
