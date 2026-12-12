---
title: CLI Reference
description: Complete reference for all PdfOcr CLI commands and options.
sidebar:
  order: 5
---

PdfOcr provides the `pdfocr` CLI with four commands: `parse`, `batch-parse`, `screenshot`, and `is-complex`. The CLI is the same whether installed via `npm`, `pip`, or built from Rust source.

## `pdfocr parse`

Parse a single document.

```
pdfocr parse [options] <file>
```

### Arguments

| Argument | Description |
|----------|-------------|
| `file` | Path to the document file, or `-` to read from stdin |

### Options

| Option | Description | Default |
|--------|-------------|---------|
| `-o, --output <file>` | Write output to a file instead of stdout | — |
| `--format <format>` | Output format: `json`, `text`, or `markdown` | `text` |
| `--image-mode <mode>` | Markdown image handling: `off`, `placeholder`, or `embed` | `placeholder` |
| `--image-output-dir <dir>` | Directory to write extracted images to. Requires `--extract-images` (or `--image-mode embed`, which implies it) | — |
| `--no-links` | Emit link anchor text as plain text (no `[text](url)`) in markdown | — |
| `--keep-headers-footers` | Keep running header/footer chrome in markdown instead of stripping it | — |
| `--keep-clipped-text` | Keep text hidden by clips (e.g. overflow from fixed-height table cells) | — |
| `--no-ocr` | Disable OCR entirely | — |
| `--ocr-language <lang>` | OCR language code (Tesseract format) | `eng` |
| `--ocr-server-url <url>` | HTTP OCR server URL, instead of the built-in `--ocr-backend` | — |
| `--ocr-backend <engine>` | Built-in OCR engine: `tesseract` or `ocria-nano` | `ocria-nano` once pulled (`pdfocr models pull ocria-nano`), else `tesseract` |
| `--ocr-server-header <header>` | Extra HTTP header for OCR server requests, as `"Name: Value"`. Repeatable | — |
| `--tessdata-path <path>` | Path to tessdata directory | — (uses `TESSDATA_PREFIX` env var) |
| `--num-workers <n>` | Pages to OCR in parallel | CPU cores - 1 |
| `--max-pages <n>` | Maximum pages to parse | `1000` |
| `--target-pages <pages>` | Pages to parse (e.g., `"1-5,10"`) | — (all pages) |
| `--dpi <dpi>` | Rendering DPI | `250` with ocria-nano, else `150` |
| `--table-model <file>` | Learned table / layout model weights (LayoutNet) | the installed ocria-nano package's |
| `--preserve-small-text` | Keep very small text | — |
| `--password <password>` | Password for encrypted/protected documents | — |
| `-q, --quiet` | Suppress progress output | — |

### Extraction options

By default, JSON output contains only text, geometry, and page metadata. Each option below is **off by default** and adds a new key to the JSON output. Enable only what you need — every one of them costs parse time and output size.

| Option | Adds to JSON | Description |
|--------|--------------|-------------|
| `--extract-images` | `images[]`, `image_error_count` | Extract embedded raster image bytes and metadata. Pair with `--image-output-dir` to write files to disk |
| `--extract-vector-graphics` | `pages[].vector_graphics` | Vector shapes and lines (`{ shapes, lines }`) with bounding boxes, stroke/fill colors |
| `--extract-annotations` | `pages[].annotations` | PDF annotations: subtype, contents, timestamps, rects, link URIs |
| `--extract-form-fields` | `pages[].form_fields` | AcroForm widgets: type, name, value, flags, options, rect |
| `--extract-structure-tree` | `pages[].structure_tree` | Tagged-PDF logical structure tree (`{ roots }`), including per-element attributes |
| `--extract-blocks` | `pages[].blocks` | Classified layout blocks in reading order (headings, paragraphs, list items, tables with per-cell boxes, code, rules, figures), each with a bounding box |
| `--extract-content-bounds` | `pages[].content_bounds` | Bounding box of actual content on the page, as a `Rect` |
| `--extract-xfa-packets` | `xfa_packets[]` (document level) | Raw XFA packets from XFA-based forms |
| `--extract-text-metadata` | extra keys on each `text_items[]` entry | Rich per-item typography: `font_height`, `font_ascent`, `font_descent`, `font_weight`, `text_width`, `font_is_buggy`, `mcid`, `fill_color`, `stroke_color`, plus `rotation` |
| `--complexity` | `pages[].complexity` | Per-page complexity signals, including the nested `layout` object. See the [Document Complexity guide](/pdfocr/guides/complexity/) |

### Examples

```bash
# Basic text parsing
pdfocr parse report.pdf

# JSON output with bounding boxes
pdfocr parse report.pdf --format json -o report.json

# Markdown output (headings, tables, lists, images, links)
pdfocr parse report.pdf --format markdown -o report.md

# Markdown with extracted images written to disk
pdfocr parse report.pdf --format markdown --extract-images --image-output-dir ./images

# Pull form fields and annotations out of a filled-in PDF
pdfocr parse form.pdf --format json --extract-form-fields --extract-annotations

# Rich typography metadata on every text item
pdfocr parse report.pdf --format json --extract-text-metadata

# Inline complexity signals (including layout) alongside the parse
pdfocr parse report.pdf --format json --complexity

# Authenticated OCR server
pdfocr parse scan.pdf --ocr-server-url https://ocr.internal/ocr \
  --ocr-server-header "Authorization: Bearer $TOKEN"

# Parse pages 1-5 only, no OCR
pdfocr parse report.pdf --target-pages "1-5" --no-ocr

# High-DPI rendering with French OCR
pdfocr parse report.pdf --dpi 300 --ocr-language fra

# Use an external OCR server
pdfocr parse report.pdf --ocr-server-url http://localhost:8828/ocr

# Pipe output to another tool
pdfocr parse report.pdf -q | wc -l

# Parse a remote file via stdin
curl -sL https://example.com/report.pdf | pdfocr parse --no-ocr -
```

---

## `pdfocr batch-parse`

Parse multiple documents in a directory.

```
pdfocr batch-parse [options] <input-dir> <output-dir>
```

### Arguments

| Argument | Description |
|----------|-------------|
| `input-dir` | Directory containing documents to parse |
| `output-dir` | Directory for output files |

### Options

| Option | Description | Default |
|--------|-------------|---------|
| `--format <format>` | Output format: `json`, `text`, or `markdown` | `text` |
| `--no-ocr` | Disable OCR entirely | — |
| `--ocr-language <lang>` | OCR language code | `eng` |
| `--ocr-server-url <url>` | HTTP OCR server URL, instead of the built-in `--ocr-backend` | — |
| `--ocr-backend <engine>` | Built-in OCR engine: `tesseract` or `ocria-nano` | `ocria-nano` once pulled (`pdfocr models pull ocria-nano`), else `tesseract` |
| `--ocr-server-header <header>` | Extra HTTP header for OCR server requests, as `"Name: Value"`. Repeatable | — |
| `--tessdata-path <path>` | Path to tessdata directory | — |
| `--num-workers <n>` | Pages to OCR in parallel | CPU cores - 1 |
| `--max-pages <n>` | Maximum pages per file | `1000` |
| `--dpi <dpi>` | Rendering DPI | `250` with ocria-nano, else `150` |
| `--table-model <file>` | Learned table / layout model weights (LayoutNet) | the installed ocria-nano package's |
| `--recursive` | Search subdirectories | — |
| `--extension <ext>` | Only process this extension (e.g., `".pdf"`) | — (all supported) |
| `--password <password>` | Password for encrypted/protected documents (applied to all files) | — |
| `-q, --quiet` | Suppress progress output | — |

`batch-parse` accepts the same [extraction options](#extraction-options) as `pdfocr parse`: `--extract-images`, `--extract-vector-graphics`, `--extract-annotations`, `--extract-form-fields`, `--extract-structure-tree`, `--extract-blocks`, `--extract-content-bounds`, `--extract-xfa-packets`, `--extract-text-metadata`, and `--complexity`.

It does **not** accept `--target-pages`, `--preserve-small-text`, `--image-mode`, `--image-output-dir`, `--no-links`, or `--keep-headers-footers`. Use `pdfocr parse` per file when you need those.

### Examples

```bash
# Parse all supported files in a directory
pdfocr batch-parse ./documents ./output

# Recursively parse only PDFs
pdfocr batch-parse ./documents ./output --recursive --extension ".pdf"

# Batch parse with JSON output and no OCR
pdfocr batch-parse ./documents ./output --format json --no-ocr
```

---

## `pdfocr screenshot`

Generate page images from a document (PDF, DOCX, XLSX, images, etc.).

```
pdfocr screenshot [options] <file>
```

### Arguments

| Argument | Description |
|----------|-------------|
| `file` | Path to the document file |

### Options

| Option | Description | Default |
|--------|-------------|---------|
| `-o, --output-dir <dir>` | Output directory | `./screenshots` |
| `--target-pages <pages>` | Pages to screenshot (e.g., `"1,3,5"` or `"1-5"`) | — (all pages) |
| `--dpi <dpi>` | Rendering DPI | `150` |
| `--password <password>` | Password for encrypted/protected documents | — |
| `-q, --quiet` | Suppress progress output | — |

### Examples

```bash
# Screenshot all pages of a PDF
pdfocr screenshot document.pdf -o ./pages

# Screenshot a Word document (requires LibreOffice)
pdfocr screenshot report.docx -o ./pages

# First 5 pages at high DPI
pdfocr screenshot document.pdf --target-pages "1-5" --dpi 300 -o ./pages

# Specific pages only
pdfocr screenshot document.pdf --target-pages "1,5,10" -o ./pages
```

---

## `pdfocr is-complex`

Check whether a document needs OCR or heavier parsing — a cheap pre-parse pass over the text layer only (no rasterization, no OCR). See the [Document Complexity guide](/pdfocr/guides/complexity/) for details.

```
pdfocr is-complex [options] <file>
```

The command prints per-page JSON to **stdout**, a human-readable verdict to **stderr**, and exits **non-zero when any page needs OCR** — so it works as a shell predicate or a `jq` source.

### Arguments

| Argument | Description |
|----------|-------------|
| `file` | Path to the document file |

### Options

| Option | Description | Default |
|--------|-------------|---------|
| `--compact` | Emit dense, whitespace-free JSON instead of pretty-printed | — |
| `--max-pages <n>` | Maximum pages to check | `1000` |
| `--target-pages <pages>` | Pages to check (e.g., `"1-5,10,15-20"`) | — (all pages) |
| `--password <password>` | Password for encrypted/protected documents | — |
| `-q, --quiet` | Suppress the stderr verdict | — |

### Examples

```bash
# Print the complexity verdict and per-page JSON
pdfocr is-complex document.pdf

# Use as a shell predicate: only parse with --no-ocr when simple
pdfocr is-complex document.pdf --quiet && pdfocr parse document.pdf --no-ocr

# List the page numbers that need OCR
pdfocr is-complex document.pdf --compact | jq '[.[] | select(.needs_ocr) | .page_number]'
```

---

## `pdfocr models`

Download, list or remove optional model packages. The one package is `ocria-nano`, PdfOcr's own OCR and table
models (see [OCR configuration](/pdfocr/guides/ocr/#ocria-nano-pdfocrs-own-models)).

```bash
pdfocr models pull ocria-nano            # download + verify (models and ONNX Runtime)
pdfocr models pull ocria-nano --from dir # install from a local directory holding the package files
pdfocr models list                       # installed packages
pdfocr models rm ocria-nano              # remove
```

| Option | Description |
|--------|-------------|
| `--from <dir>` | `pull`: install from a local directory instead of downloading |
| `-q, --quiet` | `pull`: suppress progress output |

## Global options

These options are available on all commands:

| Option | Description |
|--------|-------------|
| `-h, --help` | Show help for a command |
| `-V, --version` | Show version number |
