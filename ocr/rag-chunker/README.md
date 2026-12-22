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
