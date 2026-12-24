# Contributing to PdfOcr

Thank you for your interest in contributing to PdfOcr! This document provides guidelines and information for contributors.

## Getting Started

1. Fork the repository
2. Clone your fork:
   ```bash
   git clone https://github.com/YOUR_USERNAME/tera-rrj.git
   cd tera-rrj
   ```
3. Install prerequisites (see [Development Prerequisites](#development-prerequisites))

## What to Contribute?

In this project, we welcome a wide range of contributions, but we do want to maintain the spirit of the project. We are primarily focused on:

- Core algorithms for PDF parsing and text extraction
- OCR integrations and improvements
- Different types or modifications to output formats

We are less interested in:

- Markdown output
- Any LLM integration or agent code
- Anything that doesn't directly relate to improving the core parsing and extraction capabilities

## Architecture Overview

PdfOcr is written in Rust with bindings for multiple platforms:

```
crates/
├── pdfocr/           # Core Rust library (parsing, grid projection, OCR, output)
├── pdfium-sys/          # Raw FFI bindings to PDFium (auto-downloads pdfium)
├── pdfium/              # Safe Rust wrapper around pdfium-sys
├── pdfocr-napi/      # Node.js native addon (napi-rs)
├── pdfocr-python/    # Python extension module (PyO3 + maturin)
└── pdfocr-wasm/      # WebAssembly bindings (wasm-bindgen + wasm-pack)

packages/
├── node/                # Node.js package (pdfocr)
├── python/              # Python package (pdfocr)
└── wasm/                # WASM package (pdfocr-wasm)
```

## Development Prerequisites

You'll need the following tools installed:

| Tool | Purpose | Install |
|------|---------|---------|
| **Stable Rust toolchain** (`cargo`, `rustc`) | Core library and all bindings | [rustup.rs](https://rustup.rs) |
| **Node.js 18+ and npm** | Node.js bindings and WASM build scripts | [nodejs.org](https://nodejs.org/) |
| **napi-rs CLI** | Node.js native addon builds | `npm install` in `packages/node` installs the declared development dependency |
| **Python 3.10+ and a virtual environment** | Python bindings | [python.org](https://www.python.org/downloads/) |
| **maturin 1.x** | Python extension builds | `python -m pip install "maturin>=1.0,<2.0"` in the active environment |
| **wasm-pack** | WebAssembly builds | `cargo install wasm-pack` |

The Node.js and Python minimum versions come from their package manifests;
the core formatting and lint checks in CI use stable Rust. `npx` is included with npm;
the Node build uses the locally installed `napi` executable, so a global
napi-rs installation is unnecessary.

Native builds also need a C/C++ compiler and linker. On Windows, install the
Visual Studio **Desktop development with C++** workload. The default Tesseract
feature also requires [CMake](https://docs.rs/crate/tesseract-rs/0.4.2#system-requirements).
CI installs `libtesseract-dev` and
`libleptonica-dev` on Ubuntu, and `tesseract` and `leptonica` through Homebrew
on macOS. The Node build also calls a Bash script; make sure Bash is available
(for example, Git Bash on Windows).

For Linux wheel repair, install `patchelf` in the build environment when needed
(`python -m pip install patchelf`). It is not required by every source-build
target.

PDFium is **auto-downloaded** by the `pdfium-sys` build script — no manual setup needed. For WASM, a static `libpdfium.a` is downloaded and linked into the `.wasm` binary. For native targets, a shared library (`.dylib`/`.so`/`.dll`) is downloaded and copied to the build output.

## Building

### Important: Workspace-wide `cargo build` will fail

The binding crates (`pdfocr-python`, `pdfocr-napi`, `pdfocr-wasm`) each require their own specialized toolchain to link correctly. A plain `cargo build` at the workspace root will fail because, for example, the Python bindings need a Python interpreter to resolve `_Py*` symbols.

### Core Rust library only

```bash
cargo build -p pdfocr
```

### Node.js bindings (napi-rs)

```bash
cd packages/node
npm install
npm run build          # Builds Rust → .node addon, copies pdfium, compiles TS
```

Individual steps:
```bash
npm run build:rs       # napi build (compiles pdfocr-napi crate)
npm run build:pdfium   # Copies pdfium shared library alongside the addon
npm run build:ts       # Compiles TypeScript wrapper
```

To test locally, import from the package directly or use `npm link`:
```js
import { PdfOcr } from './packages/node/dist/lib.js';
```

### Python bindings (maturin + PyO3)

Create and activate a virtual environment from the repository root.

macOS/Linux:

```bash
python3 -m venv .venv
source .venv/bin/activate
```

Windows PowerShell:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

Then install the build tool and build the extension:

```bash
python -m pip install "maturin>=1.0,<2.0"
cd packages/python
maturin develop        # Builds Rust and installs into active virtualenv
```

`maturin develop` compiles the `pdfocr-python` crate and installs the resulting package into your current Python virtual environment. Then test with:
```python
import pdfocr
```

### WASM bindings (wasm-pack)

```bash
cd packages/wasm
npm run build          # Browser target (--target web)
npm run build:bundler  # Bundler target (webpack/vite)
npm run build:nodejs   # Node.js target
```

PDFium is statically linked into the `.wasm` binary — the output in `packages/wasm/pkg/` is fully self-contained.

Run the WASM OCR stage tests from the repository root:

```bash
NODE_PATH="$PWD/scripts/browser-compat/stage-test-support" \
  wasm-pack test --node crates/pdfocr-wasm --test ocr_stages
```

These tests run the WASM recognition stage in Node.js. They use a mock OCR
engine and control job completion without timers. The test support module
resolves linked WASI imports and fails if a test calls one of them.

## Development Workflow

### Testing Local Changes

```bash
# Parse a document (Node.js CLI)
cd packages/node && npm run build
node dist/cli.js parse document.pdf

# Python CLI
cd packages/python && maturin develop
pdfocr parse document.pdf
```

### Linting & Formatting

```bash
cargo fmt              # Format Rust code
cargo clippy           # Lint Rust code
```

### Debugging Grid Projection

When working on the grid projection algorithm, you can enable built-in debug logging and visual output instead of adding ad-hoc `console.log` statements.

**Debug logging** traces every decision the projection makes — block detection, anchor extraction, snap assignment, rendering, and flowing text classification:

```bash
pdfocr parse document.pdf --debug
pdfocr parse document.pdf --debug --debug-page 3
pdfocr parse document.pdf --debug --debug-text-filter "Total" "Revenue"
pdfocr parse document.pdf --debug --debug-region "0,100,300,200"
pdfocr parse document.pdf --debug --debug-output ./debug-output
```

**Visual grid export** generates PNG images showing text boxes color-coded by snap type (blue=left, red=right, green=center, gray=floating, yellow=flowing) with anchor lines overlaid:

```bash
pdfocr parse document.pdf --debug-visualize
pdfocr parse document.pdf --debug-visualize --debug-output ./my-debug
```

## Pull Requests

1. Fork and create a feature branch from `main`
2. Make your changes
3. Ensure linting passes (`cargo fmt --check && cargo clippy`)
4. Submit a pull request

When you submit a PR, a number of CICD checks will run. Among these, your code will be tested against a regression suite of documents to ensure that your changes don't break existing parsing capabilities. It will be up to the maintainers discretion to determine if any changes to the regression set are expected/positive or unexpected/negative.

### PR Guidelines

- Keep PRs focused on a single change
- Update documentation if needed
- Add tests for new functionality
- For parsing issues, include a test document if possible
- Approved PRs merge through a merge queue, which re-runs CI on the PR combined with the PRs queued ahead of it, so there is no need to rebase onto `main` before merging

## Publishing Rust crates

Publish the first version of each new crate from an authenticated maintainer
checkout. Publish `pdfocr-pdfium-sys`, then `pdfocr-pdfium`, then `pdfocr` so each
dependency exists when Cargo verifies the package. crates.io requires an API
token for the first version of a crate.

After each crate exists, configure its [crates.io Trusted Publisher](https://crates.io/docs/trusted-publishing)
for `darksarkar28-boop/tera-rrj`, workflow `release-crates.yml`, and environment
`release`. The GitHub Actions release workflow then requests a short-lived token.

## Reporting Issues

### Parsing Issues

If you're reporting a problem with document parsing:

1. **You must attach the document** or provide a way to reproduce the issue
2. Include the command you ran
3. Show the expected vs actual output
4. Include your PdfOcr version (`pdfocr --version`)

Issues without reproducible examples will be closed.

### Bug Reports

For other bugs:
1. Describe what you expected vs what happened
2. Include steps to reproduce
3. Include error messages/stack traces
4. Include version information

## Questions?

- Search [existing issues](https://github.com/darksarkar28-boop/tera-rrj/issues) for related questions
- Read the [README](README.md) for usage documentation

## License

By contributing, you agree that your contributions will be licensed under the Apache 2.0 License.

## Standing Production & Verification Rules (Phase 0)
- **4-Layer Exact-100% Standard**: Every feature (`R34-F01..R34-F80`) requires real persistent storage + `IF NOT EXISTS` SQL migration, real cryptography (`SHA-256`/`HMAC-SHA256`/`BLAKE3`/`AES-256-GCM`), centralized fail-closed auth (`core/auth`) with zero spoofable identity/role headers, dedicated validated REST routes + exact roadmap slug aliases, mounted interactive CRUD UI, and 100% passing positive & negative tests. See `docs/engineering/verification.md`.
- **Master Tracker Safety**: NEVER write `Closes #1`, `Fixes #1`, `Closes #2`, or `Fixes #2` on master tracker issues. Always use `Part of #1 (<FEATURE_IDs>)` or `Part of #2 (<FEATURE_IDs>)`.
- **CI Evidence Gate**: Every PR must pass `.github/workflows/tera-rrj-verification-gate.yml` and `scripts/ci/verify-pr-evidence.mjs`.
