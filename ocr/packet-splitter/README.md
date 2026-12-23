# R34-F56 packet boundary proposal

The Rust crate accepts **external embedding metadata** only. It does not perform
ONNX inference, dispatch R38 review, attest zero-PII behavior, or independently
measure F1. Its grouping responses are proposals, not approved splits. New
metadata-only records do not charge the usage ledger; historical ledger rows
are not modified. New explicitly supplied IDs are tenant-scoped.

## Local CPU PDF worker

On Linux with Poppler utilities and Tesseract English data installed:

```sh
python3 ocr/packet-splitter/packet_pdf.py < packet.pdf
```

This consumes real PDF bytes from stdin, including image-only scanned PDFs.
Poppler reads page count and rasterizes one page at a time (2048px maximum).
Tesseract returns actual OCR word confidence and coordinates; the worker uses
a conservative English closed heading taxonomy and explicit page sequence.
Page 1 starts a new document even with the same heading. No missing sequence,
conflicting markers, low-confidence header/marker, incomplete document, blank,
or unknown header is silently accepted. A one-page exhibit gets its own
range; discontinuous neighboring documents are flagged for review. Ranges
are complete, contiguous and non-overlapping. The output contains only range
indices, taxonomy labels, review reason codes, source SHA-256 and state.
The digest and document type may themselves be sensitive metadata; keep the
report tenant-scoped. It never authorizes an automatic split or asserts that
R38 has received a review request.

The worker is an offline CLI, not an authenticated API. Limits: 64 MiB PDF,
300 pages, 2048px raster edge, 256 KiB child text output, 20 seconds per child
and 600 seconds per packet (may be reduced). Anonymous Linux descriptors
avoid named PDF/raster files, child CPU/address-space/output limits and
deadlines bound processing. Failed decoding emits a constant error and no
partial JSON. This is **not** an OS zero-retention or sandbox guarantee:
trusted installed Poppler/Tesseract binaries and English data are required;
the deployment still needs restricted filesystem/network access, cgroups,
swap/core-dump controls, model and binary provenance.

## Verification

```sh
cd ocr/packet-splitter
python3 -m unittest -v test_packet_pdf
cargo fmt -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --all-targets
```

Tests include an independently labeled six-page image-only PDF with three
true boundaries (two same-type documents, one exhibit and a multi-page lab
report), ambiguous/blank pages, malformed PDFs and sequence gaps, 300-page
sequence grouping and actual oversized-page-count rejection. The PR workflow also runs
`python3 stress_packet_pdf.py` on a 300-page synthetic PDF with 100 same-type
documents and 99 fixed reference boundaries. Boundary F1 on
the small synthetic scan is a smoke test, not representative acceptance.

Remaining: licensed pinned trained ONNX page embeddings/classification,
general multilingual and unnumbered layouts, 15-type roadmap expansion,
representative 300-page throughput and held-out loan/medical corpus F1 >97%, actual
authenticated R43/R03 split export and R38 durable review integration.
