# Migrating to pdfocr

This fork uses `pdfocr` as its project, package, and executable name. Package
publication is a separate release operation; build from this checkout until the
renamed packages have been published by this repository's maintainers.

| Interface | Name in this fork |
| --- | --- |
| Rust library / executable | `pdfocr` / `pdfocr` |
| Rust public types | `PdfOcr`, `PdfOcrConfig`, `PdfOcrError` |
| Rust binding crates | `pdfocr-napi`, `pdfocr-python`, `pdfocr-wasm` |
| Rust PDFium wrappers | `pdfocr-pdfium`, `pdfocr-pdfium-sys` |
| Node package / class | `pdfocr` / `PdfOcr` |
| Node native artifacts | `pdfocr.<platform>.node` |
| Python distribution / module / class | `pdfocr` / `pdfocr` / `PdfOcr` |
| Python extension | `pdfocr._pdfocr` |
| WASM package / generated module | `pdfocr-wasm` / `pdfocr_wasm` |
| Evaluation package / module | `pdfocr-eval` / `pdfocr_eval` |
| Environment variables | `PDFOCR_MODEL_DIR`, `PDFOCR_FONT_DB_DIR`, `PDFOCR_PROJECTION_DUMP` |

Update imports, class names, executable invocations and environment variables
together. Existing option names, parse-result fields, OCR HTTP protocol, and
third-party model formats remain compatible. The CLI command name changes to
`pdfocr`; scripts should invoke the executable supplied by the chosen package.
Move any existing model cache into `~/.cache/pdfocr/models` (or set
`PDFOCR_MODEL_DIR` to its current location). Set `TESSDATA_PREFIX` or use
`--tessdata-path` to reuse installed language data.

The optional `system-tesseract` Cargo feature uses the host development libraries
instead of compiling bundled OCR libraries. The default build remains available.
PDFium downloads retain pinned SHA-256 validation and use OS certificate trust.

Unscoped npm platform packages are generated during release. Source development
uses a locally compiled native addon and a reproducible npm lockfile, without
requiring renamed binary packages to exist in a public registry first.

Historical releases, external model repositories, upstream benchmark adapter IDs
and legal attribution retain their original identifiers. See the validation
report for exact remaining references and reasons.
