# PdfOcr

[![CI](https://github.com/darksarkar28-boop/tera-rrj/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/darksarkar28-boop/tera-rrj/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-Apache_2.0-1868B5)](LICENSE)

**Extract text, Markdown and structured JSON from PDFs and scans on your own machine.**
PdfOcr reads selectable text with PDFium and uses Tesseract for scanned content.
The Rust CLI and library work locally without an API key.

[Quick start](#quick-start) · [हिंदी में शुरू करें](docs/QUICKSTART.hi.md) · [简体中文](README.zh-CN.md) · [CLI guide](docs/USAGE.md#cli-usage) · [Report an issue](https://github.com/darksarkar28-boop/tera-rrj/issues/new/choose)

## Quick start

Install [Rust](https://rustup.rs/) and the [native build tools](CONTRIBUTING.md#development-prerequisites).
The first build downloads PDFium and verifies its checksum. Build from source to use this repository's version.

```sh
git clone https://github.com/darksarkar28-boop/tera-rrj.git
cd tera-rrj
cargo build --locked -p pdfocr
./target/debug/pdfocr parse integration_tests_data/sample.pdf --no-ocr --format markdown
```

The sample starts with **Sample PDF**. Use the [system Tesseract build](#building) if you already have the native OCR libraries.

## Read a scanned receipt

```sh
./target/debug/pdfocr parse integration_tests_data/receipt.png --format json -o receipt.json
```

<table>
<tr><th>Input image</th><th>One item from <code>pages[0].text_items</code></th></tr>
<tr>
<td align="center"><img src="integration_tests_data/receipt.png" width="240" alt="Scanned shop receipt showing a total of $94,75"></td>
<td>
<pre>{
  "text": "SUM $94,75",
  "x": 142.56,
  "y": 341.28,
  "width": 118.08002,
  "height": 17.76001,
  "font_name": "OCR",
  "font_size": 14.88,
  "confidence": 0.931
}</pre>
</td>
</tr>
</table>

The coordinates locate the total on the page. OCR text, positions and confidence may vary with the language data and engine version.

## Choose an output

| Task | Example | Guide |
| --- | --- | --- |
| Extract searchable text | `pdfocr parse report.pdf --no-ocr` | [Parsing files](docs/USAGE.md#parse-files) |
| Keep headings, lists and tables | `pdfocr parse report.pdf --format markdown -o report.md` | [Markdown output](docs/USAGE.md#markdown-output) |
| Get text positions and layout | `pdfocr parse report.pdf --format json --extract-blocks` | [Layout blocks](docs/USAGE.md#layout-blocks) |
| Render selected pages | `pdfocr screenshot report.pdf --target-pages "1,3"` | [Screenshots](docs/USAGE.md#generate-screenshots) |
| Read scans in other languages | `pdfocr parse scan.pdf --ocr-language hin+eng` | [OCR setup](docs/USAGE.md#ocr-setup) |

Use `./target/debug/pdfocr` in place of `pdfocr` until the CLI is on your `PATH`.
Office document conversion requires [LibreOffice](docs/USAGE.md#office-documents-via-libreoffice).

## Building

On Debian or Ubuntu with Rust installed, you can link to the system Tesseract libraries.

```sh
sudo apt-get install build-essential pkg-config libtesseract-dev libleptonica-dev tesseract-ocr-eng
cargo build --locked -p pdfocr --features system-tesseract
./target/debug/pdfocr parse demo/docs/apple-10k-2024.pdf --no-ocr --max-pages 1
```

The first page contains `Apple Inc.`. For a release build, add `--release` and use `target/release/pdfocr`.
See the [development guide](docs/USAGE.md#building) for other platforms, bindings, tests and Docker.

## Project map

| Area | Start here |
| --- | --- |
| Rust parser, CLI and PDFium | [Rust API](crates/pdfocr/README.md) · [Source](crates/pdfocr/src) · [Architecture](docs/ARCHITECTURE.md) |
| Language bindings | [Python](packages/python/README.md) · [Node.js and TypeScript](packages/node/README.md) · [WebAssembly](packages/wasm/README.md) |
| OCR engines | [HTTP protocol](OCR_API_SPEC.md) · [Server examples](ocr/README.md) · [Models](docs/USAGE.md#ocr-setup) |
| Examples and tests | [Browser demo](wasm-demo-site) · [Sample documents](demo/docs) · [Integration tests](crates/pdfocr/tests) |
| Evaluation | [Benchmark results](docs/BENCHMARKS.md) · [Evaluation tools](dataset_eval_utils/README.md) |
| Contributing | [Build and test](CONTRIBUTING.md) · [Security policy](SECURITY.md) · [Migration notes](docs/MIGRATION.md) |

## Source and license

This repository starts from the `pdfocr-main.zip` snapshot of `pujahalder34675-creator/pdfocr`
at `3145b47a008e292e09abd3ddcb4bd64ae12fc86e`. The archive contains the source tree without its earlier Git history.
The project is based on [LiteParse by LlamaIndex at `79d6449`](https://github.com/run-llama/liteparse/commit/79d644931b58f0ecd199e778dbbc32cb4fc1a5e8).

[Apache 2.0 license](LICENSE) · [Credits](docs/USAGE.md#credits) · [Upstream changelog](CHANGELOG.md)
