# R34-F46: bounded structure-aware RAG chunks

The local Rust AST adapter is executable; it is separate from the
older WAL metadata service, which does not deliver chunks to R24.
It accepts an already parsed, ordered AST, not untrusted PDF bytes.
The pinned [tiktoken-rs 0.12.1](https://docs.rs/crate/tiktoken-rs/0.12.1)
MIT-licensed library uses its bundled `cl100k_base` vocabulary and ordinary
text encoding (no special-token interpretation or runtime downloads).
The budget of 64–8192 tokens includes the actual heading context and
table headers. The downstream model must use this same tokenizer to
interpret the budget; different models may require a different count.

```sh
cargo run --manifest-path ocr/rag-chunker/Cargo.toml --bin chunk-document < ast.json
```

Example input:
```json
{"tenant_id":"demo","document_id":"manual","revision":"v1","acl_tags":["tenant:demo"],"max_chunk_tokens":128,"blocks":[{"kind":"heading","id":"h1","page":1,"level":1,"text":"Inventory"},{"kind":"paragraph","id":"p1","page":1,"text":"Spare parts are listed below."},{"kind":"table","id":"t1","page":2,"header":["Part","Quantity"],"rows":[["Bearing","2"],["Seal","10"]]}]}
```

Each heading is emitted, and its ancestor path prefixes subsequent chunks
until a same/higher-level heading replaces it. Paragraph splitting prefers
whitespace when feasible and retains exact contiguous UTF-8 byte ranges.
Tables keep entire rows and repeat their column header in every group;
JSON row arrays preserve literal cell text, pipe characters and newlines.
An individually over-budget row or heading fails rather than truncating
text. Grouping does not claim optimal packing. Each chunk carries page,
block and source-span/row references (row ranges zero-based, end exclusive),
the heading path, original ACL metadata and exact token count. Stable
BLAKE3 IDs/manifests bind content and scope, version, tokenizer and budget.
The input CLI is capped at 1 MiB JSON, individual blocks at 64 KiB source
content, documents at 1024 blocks, output at 2048 chunks / 8 MiB serialized
chunk data. A validation error returns no partial JSON.

The caller must bind tenant/document/version to an authenticated session
and derive ACLs from R22: checking their syntax and passing through tags is
not authorization. No network calls, external index changes, or source file
retention occur in this adapter. R38 canonical document AST mapping/context,
R24 authenticated gRPC delivery and durable idempotent outbox, R42 integration
and representative independent +24% Recall@5 acceptance remain. Tests
verify actual tokenizer counts and content preservation, not retrieval lift.

The legacy configuration service now reports `metadata_only` (or
`metadata_only_degraded`), `not_dispatched`, and `sla_met: false` rather
than claiming gRPC delivery or measured recall from caller assertions.
Its legacy `chunk_manifest_blake3` field identifies configuration only;
the AST adapter exposes the actual content-bound manifest.

## Real-document retrieval smoke comparison

`fixtures/cbo_table3_4.json` contains a small annotated AST derived from
the Congressional Budget Office, [The Budget and Economic Outlook:
2026 to 2036 (February 2026)](https://www.cbo.gov/system/files/2026-02/61882-Outlook-2026.pdf),
Table 3-4 on printed pages 76–77 (PDF pages 84–85), with neighboring
PDF pages 83 and 86 as distractor text. The report SHA-256 is
`d5fe81bed08ec4f764ce416d31cc95e128297c72b2e5f16c899d2ae01eeb6b2c`.
CBO is the source of the public-domain table and text; see its
[copyright policy](https://www.cbo.gov/about/privacy#copyright).
The original PDF and any third-party images are not vendored. Table
rows are annotated from the published layout, with group labels and
year/total columns assigned explicitly; this does not test automatic
PDF-to-AST extraction. Reproduce with system Poppler:

```sh
python3 ocr/rag-chunker/fixtures/generate_cbo.py /path/to/61882-Outlook-2026.pdf \
  > /tmp/cbo_table3_4.json
cargo run --locked --manifest-path ocr/rag-chunker/Cargo.toml --bin benchmark-retrieval \
  < ocr/rag-chunker/fixtures/cbo_table3_4.json
```

Both arms use the same document AST, explicit labeled query cells,
cl100k_base encoding, 500-token budget, BM25 scoring (k1=1.2, b=0.75),
case-insensitive Unicode alphanumeric terms, and top five positive
results. The comparator flattens the same AST and cuts nonoverlapping
500-token spans, retreating only at invalid UTF-8 boundaries. A
fixture-only tenant/exact-tag inclusion filter applies before scoring
and IDF calculation; it does not implement R22 auth. Both arms derive
evidence from source intervals and row indices rather than comparing
chunk IDs or using an answer string as the retrieval criterion.
Query labels are validated against their actual source cells. Report
corpus and query hashes separately; report absolute points and
relative percentage lift (undefined when baseline recall is zero).

Observed on this **one-document, 12-query smoke fixture**:
- Whole-row Recall@5: 10/12 (83.33%) naive vs 12/12 (100%) structured,
  +16.67 percentage points / +20% relative. **This does not reach
  the roadmap's +24% recall lift.**
- Header-and-whole-row in the same retrieved chunk: 3/12 (25%) naive
  vs 12/12 (100%) structured; a secondary diagnostic of retained
  column context, not the roadmap metric.
- Seven naive chunks vs twelve structured chunks, no overlap.
  Candidate total-decade evidence rank worsens from 2 to 5 despite
  retaining the header; ranking is not universally improved.

This smoke comparison does not measure answer correctness, semantic
embedding retrieval, actual R24 index delivery or representative
production retrieval. The labeled queries are local evaluation examples,
not a held-out benchmark; expand to diverse independently labeled
documents with a frozen retrieval pipeline before making an SLA claim.
