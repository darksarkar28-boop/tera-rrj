# R34-F60 native document conversion

A separate offline Python worker consumes actual document bytes from stdin
and produces JSON containing literal-safe Markdown, measured resource
counts, source SHA-256 and an inert embedded-image manifest.

    cd ocr/office-archive-unpacker
    python3 -m venv .venv
    .venv/bin/pip install --require-hashes --only-binary=:all: -r requirements-native.txt
    .venv/bin/python native_unpack.py --name report.docx < report.docx

Supported subsets:

- DOCX/DOCM: actual OOXML paragraphs and table-cell text.
- PPTX/PPTM: actual presentation relationships and ordered slide paragraphs.
- XLSX/XLSM: workbook relationships, shared/inline strings, sparse cell
  references, formula text and cached values; never evaluates formulas.
- ODT: package signature and text paragraphs/headings.
- EML: actual MIME transfer decoding, plain preference for alternative
  bodies, recursively supported attachments, subject/body.
- MSG: pinned olefile compound-file parser for Unicode or CP1252
  subject/plain body and by-value attachment streams, not full Outlook
  MAPI/RTF fidelity.
- HTML: actual UTF-8 parser; active elements omitted, visible text read.
- ZIP / uncompressed TAR: actual contained supported documents parsed
  recursively without filesystem extraction. Plain UTF-8 text also supported.

Package extension selects the expected parser, and structural signatures
and roots are checked; unsupported RTF, encrypted and unknown binary formats
are rejected as roots (unsupported attachment types counted as omitted).
Image manifest records only recognizable file signatures, byte counts and
SHA-256s, no image bytes, active URLs or generated alt text. R38 is not
dispatched. The parser never follows external links, loads external resources,
runs formulas/macros, opens embedded OLE/ActiveX objects or writes archive
paths to disk. Macro/active members are excluded from textual output, not
rewritten into a sanitized Office document.

All untrusted content including filenames, formulas and HTML text is
rendered as indented literal Markdown blocks, never raw markup, links or
active instructions. A downstream service must still treat extracted text
as untrusted data. Input and asset digests and extracted text may be
sensitive; retain only in an authorized tenant scope.

## Bounds

16 MiB input, 8 MiB per entry, 64 MiB cumulative measured expanded bytes and
50× maximum archive member/cumulative expansion (conservatively counts
nested bytes and decoded MIME bodies), 512 entries/parts, nesting depth 4,
2 MiB per XML and Markdown output, XML depth 64/nodes 100,000, 15-second
CPU/deadline and 512 MiB process address-space cap on Linux. Reject unsafe,
duplicate or normalized alias paths, collisions, links/devices/sparse TAR,
encrypted/unsupported ZIP compression, CRC/length mismatches, malformed
XML, DTD/entity declarations, and package-escaping internal relationships.
Absolute package-root references resolve only within the exact in-memory
archive and expected part prefix; no host filesystem traversal. The CLI
returns no partial JSON on malformed/over-limit input. It is not a hardened
OS isolation or zero-retention guarantee.

The original Rust WAL service remains caller-supplied metadata only.
It renders literal text without asset links or invented alt labels, reports
no verified extraction duration, macro stripping or zip-bomb safety and
does not bill metadata as native extraction. Events omit document content.
New record IDs are tenant/idempotency scoped. Historic Markdown is projected
as literal text, not trusted markup.

## Tests

    python3 -m unittest -v test_native_unpack
    cargo fmt -- --check
    cargo clippy --locked --all-targets -- -D warnings
    cargo test --locked --all-targets

Independent synthetic package fixtures exercise real DOCX tables, slide
relationship order, shared/inline worksheet cells/formulas, actual OLE MSG
Unicode body, ODT, nested ZIP/TAR with MIME/HTML/attachment, macro/external
exclusion, hostile paths/aliases/links/CRC/encryption/ratio/depth/entry limits
and XML declarations. Actual 1,000-paragraph DOCX elapsed parser and fresh
process timings are recorded, not representative <150ms SLA evidence.

Remaining: broad Office layout, binary DOC/XLS/PPT, general CFB/Rich
Text/MSG/MIME variants, other formats/130+ parity, embedded asset access and
authenticated R25/R24/R38 integration, deployment-grade sandbox, representative
held-out performance and fidelity. #39 is a bounded UTF-8 document plan,
not an Office container parser; it can consume approved plain text after
extraction but is not a dependency of this isolated feature branch.
