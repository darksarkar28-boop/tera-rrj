---
title: Server Usage
description: Use the OCR HTTP protocol or integrate pdfocr into an HTTP application.
sidebar:
  order: 10
---

## OCR HTTP servers

The parser can send rendered page images to an OCR server using the protocol in
[`OCR_API_SPEC.md`](https://github.com/pujahalder34675-creator/pdfocr/blob/main/OCR_API_SPEC.md).
The repository includes adapters for EasyOCR, PaddleOCR, Surya, Indra and MiniCPM
under `ocr/`; each has its own model and runtime requirements.

```bash
pdfocr parse document.pdf --ocr-server-url http://localhost:8828/ocr
```

The optional native OCRIA server shares loaded model sessions between parser
processes. Build it with the `ocr-serve` feature, install the model package, and
check its available options:

```bash
cargo build --locked --release -p pdfocr --features ocr-serve
./target/release/pdfocr models pull ocria-nano
./target/release/pdfocr ocr-serve --help
```

## Parsing APIs

This repository provides SDKs and the CLI. It does not contain an Express parsing
server, Redis cache, or observability stack. Applications can wrap the Node or
Python SDK in their own HTTP routes; use worker pools and timeouts when serving
concurrent document requests, and apply upload limits suitable for the service.
See [library usage](/pdfocr/guides/library-usage/).

The separate upstream [LiteParse server](https://github.com/run-llama/liteparse-server)
uses its own package and image names. It is an external project: its releases are
not pdfocr releases and have not been validated by this repository's tests.
