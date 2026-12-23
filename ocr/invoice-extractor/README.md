# R34-F57 invoice / receipt / PO source extraction

This branch adds a local, single-page English PDF extraction and arithmetic
verification entry point. It accepts actual PDF bytes (including image-only
scans), not caller-supplied OCR output:

```sh
cd ocr/invoice-extractor
cargo build --locked --bin reconcile-invoice
python3 invoice_pdf.py --reconciler target/debug/reconcile-invoice < invoice.pdf
```

Requires trusted Linux Poppler, Tesseract and English traineddata. Poppler
validates a single unencrypted page and renders a bounded grayscale raster;
Tesseract TSV provides actual word boxes and confidence. A conservative
explicit-template parser recognizes the five heading types (invoice, receipt,
purchase order, GST invoice, VAT invoice). Supported pages must have an
explicit vendor, document/invoice/receipt/PO number, currency, line table
`Description Quantity Unit Price Total`, subtotal, tax, discount and grand
total. Tax-ID text is required for GST/VAT headings. Amounts must be unsigned
two-decimal strings without grouping separators; quantities allow six
fractional digits. Unknown lines, duplicate fields, low OCR confidence,
missing data, ambiguous amounts or reconciliation failures return review
reasons, never guessed values. Evidence boxes are original rendered-page pixel
coordinates (source SHA-256 and raster dimensions included). Header boxes
cover the label/value line; line-item boxes cover each actual OCR field.

The Python worker calls the compiled Rust reconciliation executable. It uses
exact decimal quantities from numeric JSON lexemes or decimal strings,
checked i128 multiplication and half-up minor-unit rounding, checked i64
addition, required nonnegative reported line totals, independent reported and
computed sums, a hard two-minor-unit tolerance cap, and discount <= subtotal.
Accepted currency codes are USD, INR, EUR, GBP, AUD, CAD, CHF, SGD, NZD only:
two-decimal minor units, no conversion. The explicit policy is not a
jurisdiction-specific tax calculator; GST/VAT identifiers are shape checks
only, not registration, checksum or taxpayer eligibility. Unicode vendor
normalization is a local display hint, not identity matching.

The Rust WAL service remains **caller-field metadata only**. Historical metrics
are projected without claims of independent F1 or tax registration; historical
arithmetic requires rechecking. New IDs are tenant/idempotency-scoped, new
metadata-only records do not bill extraction credits, and CloudEvents leave
out sensitive invoice details. No API performs ERP posting: every report
requires review, posting is false, and R38 delivery is not dispatched.

Limits: 32 MiB source, single page, 2048px raster edge, 512 KiB child output,
20-second child deadline and 60-second total deadline. Anonymous Linux
descriptors avoid named PDF/raster/field files; child CPU, address-space and
output limits are enforced. This is not a hardened OS sandbox or zero-retention
proof. Output contains sensitive invoice fields and source digest; operator
must authorize access, retention and destination.

## Verification

```sh
cargo fmt -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --all-targets
cargo build --locked --bin reconcile-invoice
python3 -m unittest -v test_invoice_pdf
```

Synthetic independent fixtures: one image-only invoice, four additional PDF
types, exact fractional quantity rounding, actual source boxes, duplicate /
missing / inconsistent fields, unsupported currency, low confidence, malformed
PDF, overflow and tenant isolation. Small fixture exact-field accuracy is not
representative >98.5% F1.

Remaining: general multi-page/table layouts, local licensed VLM and multilingual
OCR, model/binary attestation and sandbox, verified jurisdiction-specific tax
policies, representative held-out labels and computed header/line F1, R20/R26
source/authenticated R38 vendor review, durable ERP posting gate and live
tenant-safe deployment.
