# Single-page CPU OCR

`tesseract_page::TesseractPage` runs an installed Tesseract executable with
the English model on one PNG page. It returns measured elapsed time,
recognized words, normalized word bounds, and normalized confidence scores.
The executable path is trusted operator configuration. Input size and page
dimensions, process runtime, and captured output are bounded. Run native
OCR in a restricted worker before accepting public uploads.

Run the live-engine fixture explicitly on a host with the English model:

```sh
TEST_TESSERACT_BIN=/usr/bin/tesseract cargo test --locked \
  --manifest-path ingest/ocr/Cargo.toml --features live-tesseract-test --test tesseract_live
```

The fixture contains only synthetic text. The dedicated OCR CI job installs
Tesseract and runs this test explicitly; the dependency-free runner checks
input limits and timeout behavior. This helper does not expose the
public OWN-02 route, decode PDFs, render tables, or exercise neural-engine
fallback. The pre-existing job metadata API is unchanged.
