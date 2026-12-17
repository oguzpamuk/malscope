# Writing a New Parser (Analyzer) and Extractor (WP-2)

This guide explains how to add support for a new format under `src/malscope/analyzers/` and `src/malscope/extractors/`. The binding sources are: `docs/design/05_ARCHITECTURE.md` §8–§9, `docs/design/04_SECURITY.md` SEC-10..17 and SEC-40..49, `docs/dev/TEAM_RULES.md` (ADR-22: PE and OLE are parsed with the stdlib).

## 1. Architecture summary

```
bytes (ByteView) ──► typedetect.detect() ──► TypeInfo (real_type, subtype, secondary_types)
                                     │
                    ┌────────────────┴───────────────┐
                    ▼                                ▼
       ANALYZERS (once per model)           EXTRACTORS (produce children)
       AnalyzerInput -> parsed.*Model       ExtractInput -> ChildCandidate | LimitEvent
                    │                                │
                    ▼                                ▼
       checks ctx.model(KEY)                walker: hash, dedup, depth, tree
```

- **Type detection:** `malscope.analyzers.typedetect:detect`. Order: type hint, structural signatures (MZ/PE, OLE subtype, ZIP subtype, CAFEBABE), the `typedetect/magic.py` table (fixed-offset signatures first, then window signatures such as "first 1024 bytes"), text heuristics (XML root element, HTML, `.url`/`.scf`, EML, script scoring), and finally `text`/`unknown`. The extension only fills `claimed_extension` and breaks script ties. It never determines a binary type (FR-02).
- **Analyzer:** `AnalyzerSpec(key, applies_to, fn)`. Called once per model; the result is memoised.
- **Extractor:** `ExtractorSpec(name, version, applies_to, fn)`. Answers only "from where, and how". Depth, dedup and child counts live in the walker (SEC-13).
- **Discovery:** the WP-1 worker imports the submodules of the `malscope.analyzers` and `malscope.extractors` packages that do not start with `_`. Modules register themselves at import time. That is why helper modules are named with a `_` prefix (`_cfb.py`, `_zipdir.py`, `_base.py` ...).

## 2. Existing shared building blocks

| Module | Purpose |
|---|---|
| `analyzers/_common.py` | `Buf` (bounds-checked `u16/u32/unpack/take/clamped/cstr`), `clamp(declared, offset, size, limit)`, `entropy`, `decode` (backslashreplace), `parse_guard(model)` |
| `analyzers/_cfb.py` | MS-CFB reader: FAT/DIFAT/miniFAT, iterative directory tree, chain-cycle detection, `read()` counts against the budget |
| `analyzers/_ovba.py` | MS-OVBA decompression, `dir` stream parsing, `extract_vba(cfb)` |
| `analyzers/_oleobj.py` | Ole10Native, OLE1 (RTF objdata), moniker URLs, property sets, CompObj ProgID, BIFF8 BOUNDSHEET/NAME/FILEPASS |
| `analyzers/_zipdir.py` | Reads EOCD/CD before building a `ZipFile`; LFH/CD mismatch, overlap, prepend, concatenation |
| `analyzers/_iso.py` | ISO 9660 + Joliet, visited-extent set |
| `safety/bounded_io.py` | `inflate_bounded/inflate_all`, `gunzip_bounded`, `bz2_bounded`, `lzma_bounded(memlimit)`, `stream_zip_entry` (ratio by actual bytes read), `RatioGuard`, bounded base64/hex/ASCIIHex/ASCII85 |
| `safety/xml.py` | `safe_xml_fromstring` (rejects DTD/ENTITY, depth ≤ 256, uses defusedxml if present), `has_dtd`, `local_name` |
| `safety/names.py` | `analyze_entry_name` → `NameFlags` (traversal, RTLO, ADS, double extension, homoglyph ...), `EXEC_EXT`/`DOC_EXT`, `extension_matches` |
| `safety/fs.py` | `create_temp_dir` (0700), `write_child` / `write_child_stream` (`<sha256>.bin`, 0600, `O_EXCL\|O_NOFOLLOW`) |
| `extractors/_base.py` | `child(...)` (builds `ExtractionRecord` + `Location`, writes names only to the display/base64 fields), `limit_event(exc)`, `register_extractor` |
| `extractors/decoders.py` | Pure transforms: base64, hex, gzip/zlib, UTF-16LE, XOR |

## 3. Step by step: a new analyzer

1. **Model:** if there is no model in `core/parsed.py`, talk to WP-1 (a new `ModelKey` is needed). Adding fields to an existing model is fine, but the field must be **optional** with a default value. Keep the change small with `Edit` and add one line to `docs/adr/RFC-LOG.md`.
2. **File:** `analyzers/<format>.py`:

```python
from malscope.analyzers._common import Buf, parse_guard
from malscope.analyzers._register import register
from malscope.analyzers.base import AnalyzerInput, AnalyzerSpec

def analyze_foo(inp: AnalyzerInput) -> FooModel:
    """Produce the FooModel."""
    with parse_guard("foo"):                         # turns exceptions into ParseFailed
        buf = Buf(inp.data.buffer(), "foo")          # zero-copy memoryview
        count = clamp(buf.u32(8), 12, buf.size // 16, 10_000)  # SEC-14
        for i in range(count):
            inp.budget.check()                       # time check on every iteration
            ...
        return FooModel(...)

register("foo", AnalyzerSpec(key=FOO, applies_to=frozenset({FileType.FOO}), fn=analyze_foo))
```

3. **Type detection:** add the signature to the `typedetect/magic.py` table. If structural validation is needed, write it in `typedetect/__init__.py::_structural`. If embedded scanning is needed, add the signature to the `EMBEDDED_SCAN` list and validate it in `polyglot._valid`.
4. **Builder:** write a harmless stdlib generator under `tests/fixtures/builders/` (see `fixture-builders.md`).
5. **Tests:** `tests/unit/analyzers/`: valid, corrupt, truncated and limit tests, plus a mutation seed in the `test_misc_analyzers.py::SEEDS` list.

## 4. Step by step: a new extractor

```python
def extract_foo(inp: ExtractInput) -> Iterator[ChildCandidate | LimitEvent]:
    """Yield embedded payloads of FOO containers."""
    try:
        model = inp.models.get(FOO)                 # the analyzer result is shared
    except ModelUnavailable:
        return
    for item in model.items:
        try:
            data = collect(inflate_bounded(..., inp.budget, max_out=inp.limits.max_child_in_memory))
        except BudgetExceeded as exc:
            yield limit_event(exc, detail="foo item")  # fatal limits are re-raised
            continue
        yield child("foo", "1.0.0", LocationKind.OFFSET, data, name_raw=item.raw_name, offset=item.offset)

register_extractor("foo", "1.0.0", (FileType.FOO,), extract_foo)
```

- **Budget:** the walker does not count child bytes. `bounded_io` and `Cfb.read` already count their own output. For children produced by slicing (`ByteView.read`) or re-encoding, pass `child(..., budget=inp.budget)`. Every byte must be counted **once**.
- **Names:** a name from the sample is passed only via `name_raw=` and `path=`. `child()` stores it as `display_name` and base64. It is **never** used as a file system path (SEC-21). Writing to disk is done by the walker with `safety.fs.write_child`.
- **Decode chain:** pure transforms are recorded as `decode_chain=("base64", "gzip")`. The walker counts this chain against `max_decode_layers`.
- Symlinks, hard links, devices and overlapping ZIP entries are **not read**. Encrypted entries are tried only with `inp.passwords`.

## 5. Security checklist (before the PR)

- [ ] Counts and lengths from headers are bounded with `clamp(declared, offset, size, limit)`. No `bytearray(n)` is allocated from a declared value.
- [ ] No recursion, or depth ≤ 256. No calls to `setrecursionlimit` / `set_int_max_str_digits`. Number tokens are bounded with `\d{1,10}`.
- [ ] Chain and tree walks keep a visited set (FAT, directory, xref `/Prev`, ISO extent).
- [ ] Compressed data is unpacked only through `safety.bounded_io`. The ratio is measured against the actual bytes read.
- [ ] XML is parsed only with `safety.xml.safe_xml_fromstring`. A part containing a DTD is listed as a finding source.
- [ ] Bytes → str conversion uses `backslashreplace`/`replace` (SEC-49).
- [ ] Only `ParseFailed` / `DependencyMissing` / `EncryptedContent` / `BudgetExceeded` escape (`parse_guard`).
- [ ] No forbidden API (ruff TID251): `zlib.decompress`, `extractall`, `xml.etree` (only `safety/xml.py` is exempt), `subprocess`, `pickle` ...

## 6. Quality gate

```bash
cd malscope
python -m pytest -q tests/unit/analyzers tests/unit/extractors tests/unit/safety
ruff check src/malscope/analyzers src/malscope/extractors src/malscope/safety tests/fixtures
black --check src/malscope/analyzers src/malscope/extractors src/malscope/safety tests/fixtures
mypy --strict src/malscope/analyzers src/malscope/extractors src/malscope/safety
```

For a quick try: `from malscope.analyzers.builtin import analyze_bytes` (type detection + a single analyzer) and `from malscope.extractors.builtin import extract_all` (all applicable extractors, one level).
