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
OCR route. Automatically locating the table region, detecting split cells
without upstream markers, authenticating the route, and evaluating TEDS against
labeled documents remain separate acceptance work.

## Born-digital PDF input on Linux

With Poppler and util-linux installed, specify table boundaries in PDF points
from the left and top of each unrotated page, and the exact visible header:

```bash
set -o pipefail
python3 ocr/table-rebuilder/pdf_table_fragments.py \
  --columns 20 120 240 --top 30 --bottom 105 \
  --header Account --header Total --format csv --join-pages < input.pdf |
  cargo run --quiet --locked --manifest-path ocr/table-rebuilder/Cargo.toml --bin rebuild-table
```

Use `--join-pages` only when the selected regions are known to be one continued
table. Otherwise matching headers can still be independent. The adapter requires
a repeated header and rows on every page. It refuses words straddling the
configured boundaries and does not run OCR or infer split rows or merged cells.
For borderless tables, replace `--columns 20 120 240` with
`--infer-columns 20 240` to provide only the outside edges. Between each pair
of exact header labels, it requires one gap of at least six PDF points that
is clear across every row on that page. Pages may have different internal
column positions. Missing or competing gaps fail without emitting partial results;
use explicit columns for those layouts. Poppler has input, output, memory, CPU
and wall-time limits. PDF bytes and intermediate XML are not written to named
files. These limits are not a sandbox for a hosted endpoint.
