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
OCR route. Recognizing arbitrary or multiple table regions, detecting split cells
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

## Image-only scanned PDFs

Install Tesseract and its English language data (Ubuntu: `tesseract-ocr` and
`tesseract-ocr-eng`) in addition to Poppler. Add `--ocr-english` to the
command above for a local raster/OCR pass at 216 DPI. It supports up to eight
pages, converts word rectangles back into PDF points, and rejects a detected
word in the selected region if its confidence is below 60. The OCR stage is
bounded by image size, text/word count and a total processing deadline. No
named raster files are created. The expected header remains required; a configured region or automatic mode is needed;
OCR confidence is not an accuracy guarantee, and faint or missing text
may not be detected. This does not infer merged-cell spans, support other
languages, or establish a secure hosted OCR service.

## Header-guided automatic table region

Use `--auto-region` instead of `--columns`/`--infer-columns` and
omit `--top` and `--bottom`. Supply two or more exact column header labels.
For example:

```bash
set -o pipefail
python3 ocr/table-rebuilder/pdf_table_fragments.py \
  --auto-region --header Account --header Total --format csv --join-pages < input.pdf |
  cargo run --quiet --locked --manifest-path ocr/table-rebuilder/Cargo.toml --bin rebuild-table
```

The adapter looks for one exact complete header line per page. It selects the
immediately following regular row block, delimited by a clear vertical gap, and
finds a shared whitespace separator between adjacent columns. Page locations
may differ. It rejects duplicate header lines, missing/competing column gutters,
irregularly close rows, blank cells in the selected body, and later aligned
rows beyond the apparent end. It does not identify
arbitrary headers, irregular/multiline cells, or semantic table endings; use
manual region selection when the automatic constraints do not fit. This mode
also works with the bounded English OCR adapter.

## Offline accuracy evaluation

`table_teds.py` implements the plain-cell subset of the TEDS metric from
[Zhong et al., Image-based table recognition: data, model, and evaluation](https://arxiv.org/abs/1911.10683),
following the normalization convention of the
[PubTabNet reference evaluator](https://github.com/ibm-aur-nlp/PubTabNet/blob/master/src/metric.py).
The underlying ordered-tree edit distance is computed by the MIT-licensed
[APTED](https://github.com/JoaoFelipe/apted) library. Changes in cell spans
cost one edit; changed text is scored using normalized character edit distance.
Similarity uses the larger number of table descendants as its denominator.
For the Rust exporter's plain HTML, `th` is normalized to `td` while the row
group stays part of the tree; inline/rich markup and noncanonical containers
are deliberately out of scope. Use `--structure-only` for the version that
ignores cell text.

Install in an isolated environment:

```bash
python3 -m venv .teds-venv
.teds-venv/bin/pip install --require-hashes --only-binary=:all: --no-deps -r ocr/table-rebuilder/requirements-teds.txt
.teds-venv/bin/python ocr/table-rebuilder/table_teds.py < benchmark.json
```

Benchmark JSON is an object with a `samples` list. Each entry has a unique
`id`, an independently annotated `reference` HTML table and an optional
`prediction` HTML table. Missing/malformed predictions score zero; invalid or
unsupported references and exhausted comparison budgets fail the benchmark
rather than silently removing examples. Output contains the mean, count, and
scores by sample ID, not the cell contents. Input bytes, tree sizes, text sizes,
sample count and pair-comparison work are bounded. Score larger corpora in
batches, combining means weighted by sample count.

The hosted synthetic regression suite covers real digital PDF extraction,
image-only English OCR extraction, and a structured merged-span fixture against
independently specified reference HTML. These small fixtures test the evaluator
and pipeline, not the roadmap's >97.5% target on representative financial/legal
tables. Complex PDF layout, an approved labeled held-out corpus, and production
integration are still required for an acceptance claim.

## Explicit-region ruled digital tables

Add `--ruled` to the explicit `--columns`, `--top`, `--bottom` digital
PDF command. Columns and outer bounds must be known in PDF points.
A bounded 144 DPI grayscale rendering identifies dark horizontal and
vertical rule segments. Missing internal rules join adjacent atomic slots
only when the component is rectangular and has no contradictory interior
rules. Text is assigned from the digital PDF word boxes to the recovered
cell rectangles, including multiline cells. The verified unmerged header
is still required on each page. HTML preserves rowspan and colspan; CSV
and Markdown put text at the span origin and leave covered slots empty.
Ambiguous partial rules, open boundaries, nonrectangular components and
words crossing cell boundaries fail without output.

This opt-in mode supports up to eight digital pages with clean, axis-aligned
rules. It does not discover column coordinates, infer cross-page split rows
or handle irregular, faint, dashed or scanned ruling. It is not a general
layout recognizer or proof of production table accuracy.
