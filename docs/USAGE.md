# PdfOcr user guide

[Quick start](../README.md#quick-start) · [CLI usage](#cli-usage) · [OCR setup](#ocr-setup) · [Formats](#multi-format-input-support) · [Building](#building) · [Benchmarks](BENCHMARKS.md)

## Overview

- **Fast Text Parsing**: Spatial text parsing using PDFium, with page processing times dependent on document complexity
- **Flexible OCR System**:
  - **Built-in**: Tesseract (zero setup, bundled with the library)
  - **ocria-nano (opt-in)**: PdfOcr's own CPU models (8.1M parameters): line detector, script router, four recognizers and LayoutNet, a learned table and layout model. `pdfocr models pull ocria-nano` once, then it is the OCR backend ([details](#optional-ocria-nano-pdfocrs-own-models))
  - **HTTP Servers**: Plug in any OCR server (EasyOCR, PaddleOCR, custom)
  - **Standard API**: Simple, well-defined OCR API specification
- **Complexity Detection**: Cheaply check whether a document needs OCR or heavier parsing — route, reject, or estimate cost before a full parse
- **Screenshot Generation**: Generate high-quality page screenshots for LLM agents
- **Multiple Output Formats**: Markdown, JSON, and Text
- **Markdown Output**: Structured Markdown with headings, tables, lists, images, and links — great for feeding LLMs and RAG pipelines
- **Bounding Boxes**: Precise text positioning information
- **Multi-language**: Use from Rust, Node.js/TypeScript, Python, or the browser (WASM)
- **Worker Pool Mode** (Python & Node.js): Parse in persistent worker processes for true parallelism (PDFium otherwise serializes concurrent parses) and hard per-parse timeouts — rogue documents are killed, identified by name, and never stall the pipeline
- **Multi-platform**: Linux, macOS (Intel/ARM), Windows

```mermaid
flowchart LR
      subgraph Input["Input Formats"]
          direction TB
          PDF["PDF"]
          DOCX["DOCX"]
          XLSX["XLSX"]
          PPTX["PPTX"]
          IMG["Images"]
      end

      subgraph Core["Rust Core"]
          direction TB
          CONV["Format Conversion\nLibreOffice / Rust image + resvg + usvg crates"]
          EXTRACT["Text Extraction\nPDFium C library"]
          OCR["Selective OCR\nTesseract / HTTP / Custom"]
          MERGE["OCR Merge\nNative text + OCR results"]
          PROJ["Grid Projection\nSpatial layout reconstruction"]
          CONV --> EXTRACT
          EXTRACT --> OCR --> MERGE --> PROJ
          EXTRACT --> MERGE
      end

      subgraph Output[" Output "]
          direction TB
          JSON["Structured JSON\ntext + bounding boxes"]
          TEXT["Plain Text\nlayout-preserved"]
          SCREEN["Screenshots\nPNG rendering"]
      end

      subgraph Bindings["Language Bindings"]
          direction TB
          NAPI["Node.js / TypeScript\nnapi-rs"]
          PYO3["Python\nPyO3"]
          WASM["Browser / WASM\nwasm-bindgen"]
          CLI["CLI\ncargo / npm / pip"]
          NAPI ~~~ PYO3 ~~~ WASM ~~~ CLI
      end

      PDF --> EXTRACT
      DOCX & XLSX & PPTX & IMG --> CONV
      PROJ --> JSON & TEXT & SCREEN
      JSON & TEXT & SCREEN --> Bindings

      style Input fill:#F5F5F5,color:#000000,stroke:#37D7FA,stroke-width:2px
      style Core fill:#F5F5F5,color:#000000,stroke:#3E18F9,stroke-width:2px
      style Output fill:#F5F5F5,color:#000000,stroke:#FF8705,stroke-width:2px
      style Bindings fill:#F5F5F5,color:#000000,stroke:#FF8DF2,stroke-width:2px

      style PDF fill:#96E7F9,color:#000000,stroke:#37D7FA,stroke-width:1px
      style DOCX fill:#96E7F9,color:#000000,stroke:#37D7FA,stroke-width:1px
      style XLSX fill:#96E7F9,color:#000000,stroke:#37D7FA,stroke-width:1px
      style PPTX fill:#96E7F9,color:#000000,stroke:#37D7FA,stroke-width:1px
      style IMG fill:#96E7F9,color:#000000,stroke:#37D7FA,stroke-width:1px

      style CONV fill:#92AEFF,color:#000000,stroke:#4B72FE,stroke-width:1px
      style EXTRACT fill:#92AEFF,color:#000000,stroke:#4B72FE,stroke-width:1px
      style OCR fill:#92AEFF,color:#000000,stroke:#4B72FE,stroke-width:1px
      style MERGE fill:#92AEFF,color:#000000,stroke:#4B72FE,stroke-width:1px
      style PROJ fill:#4B72FE,color:#FFFFFF,stroke:#3E18F9,stroke-width:2px

      style JSON fill:#FFBD74,color:#000000,stroke:#FF8705,stroke-width:1px
      style TEXT fill:#FFBD74,color:#000000,stroke:#FF8705,stroke-width:1px
      style SCREEN fill:#FFBD74,color:#000000,stroke:#FF8705,stroke-width:1px

      style NAPI fill:#FFBFF8,color:#000000,stroke:#FF8DF2,stroke-width:1px
      style PYO3 fill:#FFBFF8,color:#000000,stroke:#FF8DF2,stroke-width:1px
      style WASM fill:#FFBFF8,color:#000000,stroke:#FF8DF2,stroke-width:1px
      style CLI fill:#FFBFF8,color:#000000,stroke:#FF8DF2,stroke-width:1px
```

## Installation

Use the [source instructions](#building) for this checkout. The table lists package names intended for future releases. Verify the publisher before installing a registry package.

| Language | Install | Library Docs |
|----------|---------|--------------|
| **Node.js / TypeScript** | `npm i -g pdfocr` | [Node.js README](../packages/node/README.md) |
| **Python** | `pip install pdfocr` | [Python README](../packages/python/README.md) |
| **Rust** | `cargo install pdfocr` (CLI) / `cargo add pdfocr` (lib) | [Rust README (crates.io)](../crates/pdfocr/README.md) |
| **Browser (WASM)** | `npm i pdfocr-wasm` | [WASM README](../packages/wasm/README.md) |

### Agent Skill

Coding agents can use the `pdfocr` CLI directly; see the [agent guide](../docs/src/content/docs/pdfocr/guides/agent-skill.md).
The upstream agent skill is a separate project and still uses its original command names.

## CLI Usage

Run the examples with `pdfocr` on your PATH, or use `./target/debug/pdfocr` after a local debug build.

### Parse Files

```bash
# Basic parsing
pdfocr parse document.pdf

# Parse to Markdown — headings, tables, lists, images, links
pdfocr parse document.pdf --format markdown -o output.md

# Parse with specific format
pdfocr parse document.pdf --format json -o output.json

# Parse specific pages
pdfocr parse document.pdf --target-pages "1-5,10,15-20"

# Parse without OCR
pdfocr parse document.pdf --no-ocr

# Include page-scoped vector path data in JSON
pdfocr parse document.pdf --format json --extract-vector-graphics

# Include rich per-item PDF text metadata
pdfocr parse document.pdf --format json --extract-text-metadata

# Include page annotations in structured JSON
pdfocr parse document.pdf --format json --extract-annotations

# Include AcroForm widget fields and values (repairs orphaned widgets in memory)
pdfocr parse document.pdf --format json --extract-form-fields

# Parse a remote PDF
curl -sL https://example.com/report.pdf | pdfocr parse -
```

### Markdown Output

PdfOcr can render documents directly to Markdown. This means reconstructing headings,
tables, lists, images, and links from the spatial layout. This is ideal for
feeding documents to LLMs and RAG pipelines. This mode is purely heuristics and rule-based,
so complex documents may not render perfectly, but it will be fast.

```bash
# Render to Markdown
pdfocr parse document.pdf --format markdown -o output.md

# Strip images instead of emitting placeholders
pdfocr parse document.pdf --format markdown --image-mode off

# Extract embedded images to disk and reference them from the markdown
pdfocr parse document.pdf --format markdown --image-mode embed --extract-images --image-output-dir ./images

# Extract image bytes and metadata without changing Markdown image handling
pdfocr parse document.pdf --format json --extract-images

# Emit link text as plain text (no [text](url) syntax)
pdfocr parse document.pdf --format markdown --no-links

# Include tagged-PDF logical structure in JSON
pdfocr parse document.pdf --format json --extract-structure-tree

# Include the classified layout blocks (with bounding boxes) in JSON
pdfocr parse document.pdf --format json --extract-blocks
```

Image handling is controlled by `--image-mode`:

| Mode | Behavior |
|------|----------|
| `placeholder` (default) | Emits `![](img_pN_K.png)` references in reading order |
| `off` | Strips images entirely |
| `embed` | Emits the same image references as `placeholder` |

`--extract-images` is the only option that enables embedded-image extraction.
`--image-output-dir` requires it and writes the extracted bytes to disk. JSON output
contains each image's `name`, `path`, page bbox, intrinsic pixel dimensions, rotation,
format, and duplicate relationship; pixel bytes are never embedded in JSON. Identical
image resources reuse the same output file.

Library callers can opt in with `extract_images: true` (Rust), `extractImages: true`
(Node/WASM), or `extract_images=True` (Python). It defaults to false. Markdown image
mode controls presentation only; placeholder refs are still discovered without bytes.

> Markdown reconstruction quality varies with document complexity. For the
> hardest documents (dense tables, multi-column layouts, scans),
> [LlamaParse](https://developers.llamaindex.ai/python/cloud/llamaparse/)
> remains the most accurate option.

### Vector Graphics

Vector path output is opt-in because path-heavy PDFs can produce large payloads.
Enable it with `--extract-vector-graphics`, Rust/Python
`extract_vector_graphics = true`, or JavaScript/WASM
`extractVectorGraphics: true`. Each page then includes `vector_graphics`
(`vectorGraphics` in JavaScript) with:

- `shapes`: path bounding box, stroke/fill paint state and ARGB colors, and
  whether the path contains a Bezier curve.
- `lines`: compatible horizontal/vertical segments merged using stroke width
  and paint colors, with top-left 72-DPI viewport coordinates.

The representation follows LlamaParse PDFium path extraction; PdfOcr calls
the shape rectangle `bbox` rather than PDFium's `coords`, and uses `width` /
`height` rather than `w` / `h`. The field is absent (or `None`/`undefined`) by
default. Diagonal and curved segments are represented by their parent shape but
are not emitted as lines.

### Tagged PDF structure tree

Enable `--extract-structure-tree` (Rust/Python `extract_structure_tree`,
JavaScript/WASM `extractStructureTree`) to add a page-scoped `structure_tree`.
It preserves every root and recursively exposes element type, ID, actual/alternate
text, title, typed scalar attributes, marked-content IDs, children, and referenced
link annotations. The field is absent by default; enabled untagged pages contain
`roots: []`.

### Layout blocks

The Markdown renderer works by classifying each page into blocks — headings,
paragraphs, list items, tables, code, rules, figures — and then rendering them.
Enable `--extract-blocks` (Rust/Python `extract_blocks`, JavaScript/WASM
`extractBlocks`) to get that decomposition as data instead of only as rendered
text, with the coordinates the classifier used.

Each page gains a `blocks` array in reading order — the same order, and the same
blocks, the Markdown output is built from. Every block carries:

- `kind`: one of `heading`, `paragraph`, `list_item`, `code`, `table`,
  `grid_fallback`, `rule`, `figure`.
- `bbox`: the region it occupies, in the same top-left 72-DPI viewport space as
  `text_items`. This is the union of every source line that fed the block, so a
  wrapped heading or a multi-line paragraph reports its whole band.
- `text_item_indices`: the positions in `text_items` of the items the block was
  read from, so a block links back to the text it was built from.
- Kind-specific fields, omitted when they don't apply: `text` and `level` for
  headings; `ordered` / `marker` for list items; `lines` and `lang` for code;
  `header` and `rows` for tables; `id` / `format` for figures.

Table cells are objects, not bare strings — each has `text` and its own `bbox`,
so a cell can be mapped back to the region of the page it was read from. For
ruled tables that box is the drawn grid cell; for borderless tables it is the
extent of the spans the cell was built from. Cells that exist only to square off
a ragged grid carry no `bbox`, since they have no ink behind them.

```json
{
  "kind": "table",
  "bbox": { "x": 72.0, "y": 310.5, "width": 468.0, "height": 96.0 },
  "header": [
    { "text": "Territory Code", "bbox": { "x": 72.0, "y": 310.5, "width": 120.0, "height": 24.0 } },
    { "text": "Factor",         "bbox": { "x": 192.0, "y": 310.5, "width": 96.0, "height": 24.0 } }
  ],
  "rows": [
    [
      { "text": "001", "bbox": { "x": 72.0, "y": 334.5, "width": 120.0, "height": 24.0 } },
      { "text": "1.25", "bbox": { "x": 192.0, "y": 334.5, "width": 96.0, "height": 24.0 } }
    ]
  ]
}
```

### Document metadata, content bounds, and XFA packets

Parse results (Rust/Node/Python APIs) carry the document's `/Info` `creator`
and `producer` entries when present; these are API-only and never appear in
CLI JSON output. Enable `extract_document_metadata` (JavaScript/WASM
`extractDocumentMetadata`) to add `doc_meta`/`docMeta`, a provenance object
with the `/Info` creation/modification dates, PDF version and encryption
permissions, signature state, incremental-save markers, trailer ID comparison,
the document catalog's XMP packet (capped at 64 KiB, with `xmp_truncated`
when it was cut), and source file size. It is off by default because it
streams the whole source file once; it is absent for inputs converted from a
non-PDF format, where the facts would describe the intermediate PDF rather
than your file. `xmp` needs a structural parse of the document, so it is
skipped (left absent) for sources over 16 MiB and in WASM builds — the other
fields are unaffected.
Enable `--extract-content-bounds` (Rust/Python
`extract_content_bounds`, JavaScript/WASM `extractContentBounds`) to add a
per-page `content_bounds`: the union bbox of the page's top-level content
objects in viewport coords (absent for empty pages). Enable
`--extract-xfa-packets` (Rust/Python `extract_xfa_packets`, JavaScript/WASM
`extractXfaPackets`) to add `xfa_packets` with each raw XFA packet's index,
name, byte length, and XML content; non-XFA documents yield an empty list.
All of these are off by default, so default JSON output is unchanged.

### Screenshot raster signals

Screenshots draw AcroForm field appearances (filled values, checkbox states)
on top of the page raster, so form data is visible in the render and to OCR.
Each screenshot result reports `is_solid_fill` (blank page after render), and
with `detect_screenshot_rects` (Node `detectScreenshotRects`) also `rects`:
solid same-color rectangles and lines found in the raster in viewport coords,
which covers scanned/flattened pages that carry no vector paths.

### Check Complexity

Before committing to a full parse, check whether a document actually needs OCR or
heavier processing. This is a cheap, text-layer-only pass — useful for routing
documents to different pipelines, rejecting ones you can't handle, or estimating cost.

```bash
# Print the complexity verdict and per-page JSON
pdfocr is-complex document.pdf

# Use as a shell predicate — only parse with --no-ocr when the document is simple
pdfocr is-complex document.pdf --quiet && pdfocr parse document.pdf --no-ocr

# List the pages that need OCR
pdfocr is-complex document.pdf --compact | jq '[.[] | select(.needs_ocr) | .page_number]'
```

It always prints per-page JSON to **stdout**, a human-readable verdict to **stderr**, and
exits **non-zero when any page needs OCR**. Each page carries a `needs_ocr` verdict and a
list of `reasons` (`scanned`, `no-text`, `sparse-text`, `embedded-images`, `garbled`,
`vector-text`, `annotation-text`).

### Batch Parsing

Parse an entire directory of documents:

```bash
pdfocr batch-parse ./input-directory ./output-directory
```

### Generate Screenshots

Screenshots are essential for LLM agents to extract visual information that text alone cannot capture.

```bash
# Screenshot all pages
pdfocr screenshot document.pdf -o ./screenshots

# Screenshot specific pages
pdfocr screenshot document.pdf --target-pages "1,3,5" -o ./screenshots

# Custom DPI
pdfocr screenshot document.pdf --dpi 300 -o ./screenshots
```

### CLI Reference

#### Parse Command

```
pdfocr parse [OPTIONS] <file>

Options:
  -o, --output <file>          Output file path
      --format <format>        Output format: json|text|markdown [default: text]
      --no-ocr                 Disable OCR
      --ocr-language <lang>    OCR language, Tesseract format [default: eng]
      --ocr-server-url <url>   HTTP OCR server URL (instead of the built-in --ocr-backend)
      --ocr-backend <engine>   Built-in OCR: tesseract|ocria-nano [default: ocria-nano once pulled, else tesseract]
      --tessdata-path <path>   Path to tessdata directory
      --max-pages <n>          Max pages to parse [default: 1000]
      --target-pages <pages>   Pages to parse (e.g., "1-5,10,15-20")
      --dpi <dpi>              Rendering DPI [default: 250 with ocria-nano, else 150]
      --table-model <file>     Learned table/layout model weights [default: the installed ocria-nano package's]
      --image-mode <mode>      Markdown image handling: off|placeholder|embed [default: placeholder]
      --extract-images         Extract embedded image bytes and metadata
      --image-output-dir <dir> Write extracted images; requires --extract-images
      --extract-text-metadata  Include rich PDF text metadata in text items
      --extract-vector-graphics Include page vector shapes and merged H/V lines
      --no-links               Emit link anchor text as plain text (no [text](url)) in markdown
      --keep-headers-footers   Keep running headers/footers in markdown (skip repeated-line stripping)
      --keep-clipped-text      Keep text hidden by clips (e.g. overflow from fixed-height table cells)
      --extract-annotations    Include PDF annotations in page output
      --extract-form-fields    Include AcroForm widget fields and values
      --preserve-small-text    Keep very small text
      --password <password>    Password for encrypted documents
      --num-workers <n>        Concurrent OCR workers [default: CPU cores - 1]
  -q, --quiet                  Suppress progress output
  -h, --help                   Print help
```

#### Models Command

```
pdfocr models pull <name>[@version] [--from <dir>] [-q]   Download (or install from <dir>) a model package
pdfocr models list                                         Show installed model packages
pdfocr models rm <name>                                    Remove an installed model package
```

The one package is `ocria-nano` (see [ocria-nano](#optional-ocria-nano-pdfocrs-own-models)).

#### Batch Parse Command

```
pdfocr batch-parse [OPTIONS] <input-dir> <output-dir>

Options:
      --format <format>        Output format: json|text|markdown [default: text]
      --no-ocr                 Disable OCR
      --ocr-language <lang>    OCR language [default: eng]
      --ocr-server-url <url>   HTTP OCR server URL
      --tessdata-path <path>   Path to tessdata directory
      --max-pages <n>          Max pages per file [default: 1000]
      --dpi <dpi>              Rendering DPI [default: 150]
      --recursive              Recursively search input directory
      --extension <ext>        Only process files with this extension (e.g., ".pdf")
      --password <password>    Password for encrypted documents
      --num-workers <n>        Concurrent OCR workers
  -q, --quiet                  Suppress progress output
  -h, --help                   Print help
```

#### Screenshot Command

```
pdfocr screenshot [OPTIONS] <file>

Options:
  -o, --output-dir <dir>       Output directory [default: ./screenshots]
      --target-pages <pages>   Pages to screenshot (e.g., "1,3,5" or "1-5")
      --dpi <dpi>              Rendering DPI [default: 150]
      --password <password>    Password for encrypted documents
  -q, --quiet                  Suppress progress output
  -h, --help                   Print help
```

#### Is-Complex Command

```
pdfocr is-complex [OPTIONS] <file>

Options:
      --compact                Emit dense, whitespace-free JSON instead of pretty-printed
      --max-pages <n>          Max pages to check [default: 1000]
      --target-pages <pages>   Pages to check (e.g., "1-5,10,15-20")
      --password <password>    Password for encrypted documents
  -q, --quiet                  Suppress the stderr verdict
  -h, --help                   Print help
```

Prints per-page JSON to stdout and a `COMPLEX`/`SIMPLE` verdict to stderr; exits non-zero
when any page needs OCR, so it composes as a shell predicate.

## OCR Setup

### Default: Tesseract

Tesseract is bundled and works out of the box:

```bash
pdfocr parse document.pdf                    # OCR enabled by default
pdfocr parse document.pdf --ocr-language fra # Specify language
pdfocr parse document.pdf --no-ocr           # Disable OCR
```

For offline or air-gapped environments, set `TESSDATA_PREFIX` to a directory containing pre-downloaded `.traineddata` files:

```bash
export TESSDATA_PREFIX=/path/to/tessdata
pdfocr parse document.pdf --ocr-language eng
```

Or pass the path directly:

```bash
pdfocr parse document.pdf --tessdata-path /path/to/tessdata
```

### Optional: ocria-nano (PdfOcr's own models)

ocria-nano is PdfOcr's own model package: a text-line detector, a script router, four
recognizers (Latin, CJK, right-to-left, and a world-script model covering about 17 more scripts) and
LayoutNet, a learned table and layout model. Everything runs in-process on CPU through ONNX Runtime,
which is downloaded with the models. It is opt-in, the models are not bundled and are licensed
separately from PdfOcr.

```bash
pdfocr models pull ocria-nano     # once: models + ONNX Runtime, checked against pinned sha256 (60-75 MB)
pdfocr parse scan.pdf             # ocria-nano is now the OCR backend
pdfocr parse scan.pdf --ocr-backend tesseract   # back to Tesseract for one run
pdfocr models list                # installed packages
pdfocr models rm ocria-nano       # remove
```

- Once pulled, ocria-nano is the default backend and pages are rendered at 250 dpi (150 with
  Tesseract); `--dpi` overrides it. LayoutNet runs whenever ocria-nano is the backend, also with
  `--no-ocr`.
- Offline / air-gapped machines: `pdfocr models pull ocria-nano --from <dir>` installs from a directory
  holding the package files. `PDFOCR_MODEL_DIR` moves the model directory (default
  `~/.cache/pdfocr/models`), and `ORT_DYLIB_PATH` points at an existing ONNX Runtime library.
- `--ocr-language` applies to Tesseract only: ocria-nano detects the script of each line itself.
- From Python and Node.js:

```python
from pdfocr import PdfOcr, models
models.pull("ocria-nano")
PdfOcr(ocr_backend="ocria-nano").parse("scan.pdf")
```

```typescript
import { PdfOcr, models } from "pdfocr";
models.pull("ocria-nano");
await new PdfOcr({ ocrBackend: "ocria-nano" }).parse("scan.pdf");
```

- In the browser and on edge runtimes, the WASM package runs the same models: see
  [`packages/wasm`](../packages/wasm/README.md#built-in-ocr-ocria-nano).

### Optional: HTTP OCR Servers

For higher accuracy or better performance, you can use an HTTP OCR server. We provide ready-to-use example wrappers for popular OCR engines:

- [EasyOCR](../ocr/easyocr/README.md)
- [PaddleOCR](../ocr/paddleocr/README.md)

You can integrate any OCR service by implementing the simple PdfOcr OCR API specification (see [`OCR_API_SPEC.md`](../OCR_API_SPEC.md)).

The API requires:
- POST `/ocr` endpoint
- Accepts `file` and `language` parameters
- Returns JSON: `{ results: [{ text, bbox: [x1,y1,x2,y2], confidence }] }`

## Multi-Format Input Support

PdfOcr supports **automatic conversion** of various document formats to PDF before parsing.

### Supported Input Formats

#### Office Documents (via LibreOffice)
- **Word**: `.doc`, `.docx`, `.docm`, `.odt`, `.rtf`, `.pages`
- **PowerPoint**: `.ppt`, `.pptx`, `.pptm`, `.odp`, `.key`
- **Spreadsheets**: `.xls`, `.xlsx`, `.xlsm`, `.ods`, `.csv`, `.tsv`, `.numbers`

Install LibreOffice for automatic conversion:

```bash
# macOS
brew install --cask libreoffice

# Ubuntu/Debian
apt-get install libreoffice

# Windows
choco install libreoffice-fresh
```

> _On Windows, you may need to add LibreOffice's program directory (usually `C:\Program Files\LibreOffice\program`) to your PATH._

#### Images (native support)
- **Formats**: `.jpg`, `.jpeg`, `.png`, `.gif`, `.bmp`, `.tiff`, `.webp`, `.svg`

> ![NOTE]
>
> As of [v2.8.0](https://github.com/run-llama/liteparse/releases/tag/crates-v2.8.0), `imagemagick` is no longer required to convert images to PDF. Conversion is natively
> handled by the rust code.

## Environment Variables

The core CLI and bindings require no `.env` file, cloud API key, or OCR server. To use an
optional OCR server, pass its full endpoint with `--ocr-server-url` or use the corresponding
option in the bindings. The [MiniCPM-OCR example](../ocr/minicpmocr/README.md) requires
`MINICPM_OCR_BASE_URL` for its inference server and accepts `MINICPM_OCR_API_KEY` if that
server requires authentication.

| Variable | Description |
|----------|-------------|
| `TESSDATA_PREFIX` | Path to a directory containing Tesseract `.traineddata` files. Used for offline/air-gapped environments. |
| `PDFOCR_MODEL_DIR` | Directory for optional model packages (`pdfocr models`); default `~/.cache/pdfocr/models` (`%LOCALAPPDATA%\pdfocr\models` on Windows). |
| `ORT_DYLIB_PATH` | An ONNX Runtime shared library to use for ocria-nano instead of the one `pdfocr models pull` installs. |
| `HF_TOKEN` | Hugging Face token, sent only to huggingface.co when pulling models (needed for a private mirror only). |
| `HF_HOME` | Location of the Hugging Face token cache when `HF_TOKEN` is unset. |
| `PDFOCR_FONT_DB_DIR` | Directory for an optional font database used during parsing. |
| `PDFIUM_LIB_PATH` | Directory containing a local PDFium library for runtime loading. Set `PDFIUM_INCLUDE_PATH` as well to use the local installation when building. |

## Development

The project is a Rust workspace with the core library and language-specific binding crates.

```
crates/
├── pdfocr/          # Core library + CLI binary
├── pdfocr-napi/     # Node.js bindings (napi-rs)
├── pdfocr-python/   # Python bindings (PyO3)
├── pdfocr-wasm/     # WASM bindings (wasm-bindgen)
├── pdfium/             # PDFium Rust wrapper
└── pdfium-sys/         # PDFium FFI bindings
packages/
├── node/               # npm package (TS wrapper + native binary)
├── python/             # PyPI package (Python wrapper + native binary)
└── wasm/               # WASM npm package
```

### Building

Install the [development prerequisites](../CONTRIBUTING.md#development-prerequisites)
before building from source. All builds need the Rust toolchain; the bindings
also need their language-specific tools. The Python build needs an active
virtual environment, and the WASM build needs `wasm-pack`.

On Windows, use the Rust MSVC toolchain with Visual Studio Build Tools (Desktop development
with C++ and a Windows SDK), CMake, and Git Bash for the Node.js build scripts. For WSL 2
with Ubuntu, install the Linux build prerequisites inside WSL:

```bash
sudo apt-get update
sudo apt-get install -y build-essential clang libclang-dev cmake pkg-config \
  libtesseract-dev libleptonica-dev tesseract-ocr-eng
```

PDFium is downloaded during the build. The default OCR feature builds Tesseract support.
Install LibreOffice for Office document conversion or the full integration suite. Core PDF and image parsing
uses PDFium and native Rust image conversion, so it requires no Poppler, Ghostscript, or
ImageMagick installation.

Run each example below from the repository root.

Use the checked-in Cargo lockfile for repeatable builds. On Linux with the Tesseract
and Leptonica development packages, add `--features system-tesseract` to the core build and test commands.

Three upstream tests expect exactly two pages from the Office fixture. LibreOffice versions can
paginate that file differently. [CI](../.github/workflows/ci.yml) filters those three tests and
checks the converted document's content directly.

```bash
# Build and test the core CLI
cargo build --locked --release -p pdfocr
cargo test --locked -p pdfocr
./target/release/pdfocr parse demo/docs/apple-10k-2024.pdf --no-ocr --max-pages 1
```

```bash
# Build Node.js bindings
cd packages/node
npm ci --ignore-scripts
npm run build
npm test
```

```bash
# Build Python bindings
cd packages/python && maturin develop --release
```

```bash
# Build WASM
cd packages/wasm && npm run build
```

The source-built Docker images use `Dockerfile` for the base CLI and `full.Dockerfile` for
the CLI with LibreOffice. From the repository root, use `docker build -t pdfocr .` or
`docker build -f full.Dockerfile -t pdfocr:full .`. Docker Desktop can run these Linux containers
with its WSL 2 backend.

We provide a fairly rich `AGENTS.md`/`CLAUDE.md` that we recommend using to help with development + coding agents.

## License

[Apache 2.0](../LICENSE)

## Credits

Built on top of:

- [PDFium](https://pdfium.googlesource.com/pdfium/) - PDF rendering and text extraction
- [Tesseract](https://github.com/tesseract-ocr/tesseract) - OCR engine (via tesseract-rs)
- [EasyOCR](https://github.com/JaidedAI/EasyOCR) - HTTP OCR server (optional)
- [PaddleOCR](https://github.com/PaddlePaddle/PaddleOCR) - HTTP OCR server (optional)
- [napi-rs](https://napi.rs/) - Node.js native bindings
- [PyO3](https://pyo3.rs/) - Python native bindings
- [wasm-bindgen](https://github.com/wasm-bindgen/wasm-bindgen) - WebAssembly bindings
