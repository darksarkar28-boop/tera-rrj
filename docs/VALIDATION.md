# pdfocr rebranding and validation

> Historical report from the imported PdfOcr project, branch `rebrand-pdfocr-and-validate`.
> The results below describe the original author's environment. For this checkout,
> follow the [build instructions](../README.md#building).

## Scope and baseline

Reviewed the Rust workspace, bindings and package loaders, OCR adapters, document
fixtures, evaluation utilities, browser demo, Dockerfiles, scripts and workflows.
[Architecture](ARCHITECTURE.md) describes their actual responsibilities and
[Migration](MIGRATION.md) lists the renamed interfaces. Before changes, the core
library baseline passed 566 tests. A frozen Cargo build failed because the
checked-in lockfile was stale; npm's manifest/lockfile platform versions also
mismatched. Python tests referenced APIs no longer present in the implementation.

Project-owned crates, directories, imports, classes, native extensions, npm/Python
packages, CLI entry points, environment variables, docs routes, release artifacts
and internal links now use pdfocr names. Original author credits, Apache license,
external model licenses, historical release links and external adapter contracts
are preserved. Renamed registry packages have not been published by this work;
source builds and locally built packages were validated.

## Repairs

- Regenerated Cargo, npm and Python/evaluation lockfiles; repaired all workspace,
  PyO3/maturin, N-API, WASM and binary-loader names.
- Added supported `system-tesseract` Cargo features for restricted native build
  environments. PDFium retains pinned hashes, uses OS certificate trust and
  rebuilds when explicit library/cache settings change. Fresh-download and cache
  switch checks succeeded with TLS verification enabled.
- Generated npm release-only platform dependencies from validated artifacts, so
  development installs do not depend on unpublished renamed binary packages.
  Release jobs propagate platform publication failures and include licenses.
- Corrected Node's minimum N-API-compatible version and test discovery on Node 24.
- Repaired Python native configuration access and strict boundary typings.
- Repaired evaluation provider imports and screenshot rendering against the
  implemented PNG-byte SDK API; kept optional competitor imports lazy.
- EasyOCR rejects invalid images with HTTP 400 before model initialization;
  regression cases cover empty, corrupt and truncated uploads. Heavy EasyOCR and
  Surya imports occur when their models are used.
- The browser demo loads this checkout's WASM package and frees native objects on
  success and failure. Deployment bundles the built artifacts. Web, Node.js and
  bundler postprocessing is tested; npm packaging now includes the generated
  JS/WASM/types and Apache license instead of dropping them through a nested
  ignore file.
- Corrected dataset and benchmark scripts' error propagation/preflight behavior;
  dataset uploads and external documentation sync require explicit destinations.

## Personally executed feature checks

PASS applies to the stated scope only. Mocked model output verifies adapter
contracts, not recognition quality. Partial coverage is stated explicitly.

| Feature | Personally tested | Result | Evidence |
| --- | --- | --- | --- |
| PDF parsing, text and spatial extraction | Yes | PASS | Rust suite; Node/Python SDK tests; real `sample.pdf` and Apple 10-K |
| Bounding boxes and word boxes | Yes | PASS | `block_word_boxes`, SDK spatial tests, browser JSON checks |
| Document metadata and complexity | Yes | PASS | Rust metadata/integration tests; Node SDK metadata checks |
| Reading order and multicolumn layout | Yes | PASS | Projection unit tests and layout regression PDFs |
| Rotated pages and orientation corrections | Yes | PASS | Rust orientation integration tests, including screenshot corrections |
| Scanned PDFs and images | Yes | PASS | Rust image tests; English receipt Tesseract CLI/container checks |
| Image, figure and vector extraction | Yes | PASS | Rust form-image/stage suites; real inline-image Node regression |
| Rendering, screenshots, citations/search rectangles | Yes | PASS | Rust screenshot/search suites; SDK screenshot tests |
| Forms, annotations and font processing | Yes | PASS | AcroForm/annotation/font regression fixtures and SDK tests |
| OCR recognition, confidence and boxes | Yes, English Tesseract | PASS | Receipt image recognizes SHOP and total 94,75 with boxes/confidence |
| OCR language configuration | Partly | PASS | Real English setting and language mapping/unit tests; broad multilingual quality unverified |
| OCR merging, fallback and worker refill | Yes | PASS | Rust OCR merging, fatal/partial failure and scheduling tests |
| External OCR HTTP fields, headers and protocol | Yes | PASS | Rust HTTP OCR tests; FastAPI adapter suites |
| EasyOCR, Surya and Indra adapters | Yes, mocked predictions | PASS | 27 adapter tests, including invalid uploads and recovery |
| Real EasyOCR/PaddleOCR/Surya/Indra/MiniCPM inference | No | BLOCKED | Heavyweight SDKs/models and backend services not installed |
| PaddleOCR and MiniCPM adapter test suites | No | BLOCKED | Required heavyweight SDK imports unavailable |
| OCRIA model lifecycle and native recognition | Partly | BLOCKED | Model/package units compile; real learned inference requires separately downloaded models/runtime |
| Optional OAR/GPU inference backends | No | BLOCKED | Separate models, acceleration dependencies and hardware unavailable |
| Plain text, JSON and Markdown | Yes | PASS | Rust output/layout tests; CLI and SDK output assertions |
| Tables, math, headings, paragraphs and lists | Yes, deterministic logic | PASS | Rust table/math/layout tests and real layout regression fixtures; learned model inference unverified |
| Image and Office conversion | Yes | PASS | Rust conversion suite; full Docker `.doc`; real generated DOCX/XLSX/PPTX content checks |
| Rust library and CLI | Yes | PASS | Full core suite; version/help; generated edge-fixture checks |
| Python SDK, CLI, async interface and pool | Yes | PASS | Native build/import, SDK suite, strict mypy and CLI tests |
| Node SDK, CLI, ESM/CJS exports and pool | Yes | PASS | Native build/import, TypeScript build and Node suite |
| WASM browser and edge runtime | Yes | PASS | Chromium and Miniflare parse 121 pages, 463044 characters |
| Browser demo and WASM cleanup | Yes | PASS | Local-package demo E2E: 6 checks, success/failure cleanup |
| WASM OCR recognition scheduling | Yes, mock OCR | PASS | Browser concurrency/failure scenarios; five release-mode stage tests |
| Batch and concurrent processing | Yes | PASS | Rust batch/refill tests, SDK batch/pool/timeouts |
| Corrupt, zero-byte and zero-page PDFs | Yes | PASS | `tests/validate_cli_edges.py`, clean failures/coherent empty output |
| Encrypted PDFs and passwords | Yes | PASS | Generated fixture rejects missing/wrong password and extracts with correct password |
| Large-document page accounting/limits | Yes | PASS | Generated 256-page PDF returns 3 selected pages with correct total |
| Docker base and full images | Yes | PASS | Both built; base PDF/OCR and full Office runtime checks |
| Dataset scripts and evaluation renderer | Yes | PASS | Dataset script regression suite and evaluation utility tests |
| Full competitor/regression benchmarks | No | BLOCKED | External harness checkouts/datasets are absent; preflight correctly exits 2 |
| macOS, Windows and alternate CPU binaries | No | BLOCKED | Local machine is Linux x64; CI matrix updated but not executed here |
| GitHub Actions | No | BLOCKED | GitHub API domain blocked by current environment network policy; no run results claimed |

## Commands and final counts

Final counts are recorded after the last affected reruns. Repeated baseline and
rerun cases are not added to the unique final-suite total. Functional smoke
checks, builds, lint/type checks and performance observations are separate from
automated test-case totals. See the final results below.

| Final suite | Passed | Failed | Skipped/ignored |
| --- | ---: | ---: | ---: |
| Rust core, CLI and integration | 676 | 0 | 0 |
| PDFium wrappers and compile-fail doctest | 12 | 0 | 0 |
| Python native SDK/CLI/pool | 49 | 0 | 0 |
| Node native SDK/CLI/pool/release metadata | 29 | 0 | 1 |
| Evaluation utilities | 5 | 0 | 0 |
| OCR adapter contracts | 27 | 0 | 0 |
| Dataset script regressions | 4 | 0 | 0 |
| WASM OCR stage suite | 5 | 0 | 0 |
| Total | 807 | 0 | 1 |

The Node skip is the case-insensitive filename-collision test gated to Windows
and macOS; the current host is Linux. Thus 808 cases were selected in these
suites, 807 executed and passed, and one skipped. Builds/type/lint checks and
functional smoke scenarios below are not counted again in that subtotal.

Additional functional checks passed: seven generated CLI edge cases, six demo
E2E checks, three container runtime cases, native English receipt OCR, three generated WASM targets and package-file inclusion,
three DOCX/XLSX/PPTX conversion cases, browser
and edge compatibility harnesses, isolated native and WASM npm-tarball installation/import/real parsing/CLI,
and three performance-observation parses.

Core command (repository root):

```sh
cargo test --locked -p pdfocr --features system-tesseract -j 2
cargo test --locked -p pdfocr-pdfium -p pdfocr-pdfium-sys
cargo fmt --all -- --check
cargo clippy --locked -p pdfocr --all-targets --features system-tesseract
cargo check --locked -p pdfocr --no-default-features
```

SDK commands: `npm ci`, `npm test` in `packages/node`; `maturin develop --features
system-tesseract`, `python -m pytest tests` and `python -m mypy pdfocr` in
`packages/python`. Evaluation: `python -m pytest tests` in `dataset_eval_utils`.
Adapters: `python -m pytest test_server.py` separately in each tested adapter dir.
Edge checks: `uv run --with pypdf python tests/validate_cli_edges.py`; select a
binary using `PDFOCR_BIN` and inherit the appropriate PDFium loader settings.

WASM stages: `NODE_PATH="$PWD/scripts/browser-compat/stage-test-support" wasm-pack test --node --release crates/pdfocr-wasm --test ocr_stages`.
WASM: `npm run build` and `npm run test:targets` in `packages/wasm`, then repository-root browser/edge
harnesses and the demo E2E script. Docker builds used BuildKit's optional trusted
CA-bundle secret for this environment's proxy, without weakening TLS or embedding
credentials/certificates into source or runtime images. The full optimized WASM
build completed using Binaryen 130, downloaded with verified TLS and checked
against the official release asset SHA-256. Browser, demo and edge checks passed
again against the optimized package.

Cargo formatting and clippy completed; clippy reports existing code-style and
dead-code warnings. They were not suppressed or promoted into unrelated source
rewrites. Python strict mypy and TypeScript checking passed. All workflow YAML
passed actionlint; shell/JavaScript/Python build-script syntax checks passed.
Four existing OCR adapter lockfiles passed `uv lock --check`.

## Performance observation

Three warmed debug CLI runs parsed ten Apple 10-K pages with OCR off in
14.1117, 13.2400 and 12.0587 seconds; each returned 42320 text characters.
Concurrent builds were active, so these are functional timing observations,
not a comparative performance or accuracy benchmark. Full throughput, GPU,
multilingual quality and memory-load characterization remain unverified.

## Publication and limitations

Commits are pushed to the dedicated branch. This work publishes no packages,
images, website, dataset or merged code. GitHub API access is blocked at the
network proxy, preventing PR creation and Actions inspection. The environment
draft includes `api.github.com`; saving the relevant environment settings is
required before retrying those operations. A saved draft alone does not change
the running policy. The actual PR attempt returned `Post "https://api.github.com/graphql": Forbidden`. No CI-run or PR link is invented.

[Intentional previous-name references](REBRANDING_EXCEPTIONS.md) records exact
source line links and reasons. Apache license and upstream author attribution
are retained.
