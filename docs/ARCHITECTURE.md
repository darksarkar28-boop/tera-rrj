# pdfocr architecture

The Cargo workspace contains a core library/CLI, two PDFium wrappers and three
binding crates. Native PDFium calls are synchronized; Python and Node worker
pools use separate processes for parallel parsing and recover from stalled jobs.
The WASM binding statically links PDFium and exposes staged extraction, OCR and
projection for browser and edge runtimes.

The parser loads PDFs or converts images/Office documents, extracts native text,
font information and optional document objects, runs selected OCR, merges text,
reconstructs reading order and layout, and formats plain text, JSON or Markdown.
The stages also expose metadata, complexity checks, search rectangles, screenshots,
form fields, annotations, graphics, figures and structural layout blocks.

| Directory | Responsibility and dependencies |
| --- | --- |
| `crates/pdfocr` | Parser, CLI, stages, extraction, projection, layout, outputs; Tokio, serde, clap, image, resvg/usvg, lopdf |
| `crates/pdfium-sys`, `crates/pdfium` | FFI and safe wrappers; verified native/static PDFium assets |
| `crates/pdfocr-napi` | napi-rs boundary and JavaScript-facing types |
| `crates/pdfocr-python` | PyO3 boundary and native Python CLI bridge |
| `crates/pdfocr-wasm` | wasm-bindgen boundary, callback OCR, bounded recognition workers, WASI import stubs |
| `packages/node` | TypeScript SDK/CLI, native loading, process pool, dual ESM/CJS exports |
| `packages/python` | Typed Python SDK/CLI, async interface, process pool, maturin packaging |
| `packages/wasm`, `wasm-demo-site` | wasm-pack distribution, WASI patching, browser demonstration |
| `ocr` | Five independent HTTP OCR adapter applications with model-specific dependencies |
| `dataset_eval_utils` | Dataset extraction, parser providers, comparison/evaluation; optional competitor backends |
| `scripts`, `.github` | Native and WASM builds, releases, API docs, browser/edge checks, dataset regression |
| `demo/docs`, `integration_tests_data`, crate tests | Real PDF/image/Office and layout regression fixtures |
| `docs` | Guides, migration notes, architecture and validation evidence |

Default OCR uses Tesseract. OCRIA loads optional separately downloaded ONNX models
and runtime; its WASM build uses tract. An optional OAR backend exposes additional
runtime/acceleration features. HTTP OCR sends multipart images and configurable
per-document/per-page fields; external adapters implement the shared response
schema. Third-party OCR models and their separate licenses are not renamed.

Office conversion invokes LibreOffice. Image conversion is implemented in Rust.
No parsing API server, Redis stack, competitor harness checkout or GPU runtime is
bundled in this repository. Release workflows build platform-specific artifacts;
PyPI/npm/crates.io publishing, GHCR images, Pages and dataset uploads require their
own repository settings and credentials.
