# Structured table reconstruction (R34-F44)

Run `cargo run --manifest-path ocr/table-rebuilder/Cargo.toml --bin rebuild-table`
with one JSON request on standard input, choosing `html`, `markdown`, or `csv`.
For example:

```json
{"format":"html","pages":[{"page":1,"headers":["A","B"],"rows":[[{"text":"Both columns","colspan":2}]]},{"page":2,"continues_previous":true,"headers":["A","B"],"rows":[[{"text":"Left"},{"text":"Right"}]]}]}
```

The JSON response contains rendered table groups with their first and last source
page. The adapter supplying fragments sets `continues_previous` only when the layout
identifies a continuation. A marked but incompatible boundary produces separate
tables. Exact repeated column headers are emitted once for a joined group.
Native row spans are limited to a physical page and may not overlap.
An upstream adapter can mark the first body row with `continues_split_row`
in addition to `continues_previous`. The stitcher pairs it with the preceding
page's final row only if both cover all columns with identical horizontal
spans and no vertical span at the seam. Nonempty pieces are joined with a
newline. An unsafe seam renders two separate tables without dropping data. HTML retains spans; CSV and Markdown leave their covered
positions blank. CSV prefixes spreadsheet-like formulas with a literal quote.

The CLI caps input at 512 KiB and enforces page, column, slot, and text budgets.
It opens no files, sends no requests, and stores no records; its caller owns
the input and output lifecycle. This is not the legacy WAL service or a hosted
OCR route. Extracting page fragments from actual PDFs, inferring borderless
columns or detecting split cells without upstream markers, authenticating the route, and measuring TEDS
against labeled documents are separate acceptance work.
