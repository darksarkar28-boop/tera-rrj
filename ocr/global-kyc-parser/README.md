# R34-F58 local MRZ and QR review

This is a conservative offline review worker, **not an identity verifier**.
Use only an authorized, already-cropped grayscale P5 PGM frame. It accepts
one canonical 32–2048px by 32–2048px image; arbitrary image codecs, PDF,
camera acquisition, automatic crop detection, other MRZ formats and
multilingual field extraction are not implemented.

```sh
cd ocr/global-kyc-parser
cargo build --locked --bin kyc-pixel-review
python3 review_crop.py --mode mrz --worker target/debug/kyc-pixel-review < crop.pgm
python3 review_crop.py --mode qr --worker target/debug/kyc-pixel-review < crop.pgm
```

The MRZ path uses actual local Tesseract English OCR with a constrained
character set and strict two-row TD3 parsing. It rejects unsupported
characters/lengths, invalid calendar dates and check digits. It does **not**
guess or repair uncertain characters. TD3 positions/checks follow [ICAO
Doc 9303 Part 4, sections 4.2.2.2 and 4.2.4](https://www.icao.int/publications/documents/9303_p4_cons_en.pdf).
A conservative ±20-year window around current UTC gives an expiry review
state, not a globally valid expiry or birth-century policy. Only a narrow
fully numeric date and three-letter code subset is supported. A checksum
match is not evidence that an identity or document is genuine.

The QR path uses the locked MIT/Apache-2.0/ISC rqrr library to detect a
single grid and decode actual payload bytes into a bounded counting writer,
not the output. Multiple/invalid/blank grids fail closed. QR presence is
**not** Aadhaar or any issuer-specific signature verification. No decoded
payload, raw MRZ, identifying fields or content digest is printed. Pixel
contrast percentile spread and mean-neighbor difference are measured crop
detail proxies, not independently validated glare/blur/tamper detectors.
Every result requires review; authenticity and KYC approval are always false.

Children are bound by input size, CPU, address-space, output and process
deadline limits. Anonymous Linux memfd descriptors avoid named raster/text
files; child stderr is suppressed. This is not a system-level zero-retention,
memory-lock or network sandbox proof. Operators must provide trusted local
binaries and manage data authorization.

## Legacy metadata WAL service

The original service accepts supplied observations only. It cannot attest
image quality, transport redaction, tamper, expiry, independent F1 or KYC.
New writes require an operator-provided stable secret via `new_with_key`;
the compatibility constructor fails closed for writes without the secret.
Keyed BLAKE3 binds tenant, idempotency and request without persisting raw
values or unkeyed raw ID/MRZ digests; stable-key replay survives reopening.
Keep this key in an authorized secret manager; rotation/migration is not
implemented. New responses remove raw document references, identifier
previews, name initials, dates, status notes, raw correlation IDs and
unkeyed ID hashes; no new extraction units are billed. The authenticated
caller must supply an opaque tenant identifier. Historical WAL bytes are
not changed; old projections suppress sensitive fields and cannot be
updated without an authorized migration. No claim of actual R08 transport
redaction or secure deletion is made.

## Verification

```sh
cargo fmt -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --all-targets
cargo build --locked --bin kyc-pixel-review
python3 -m unittest -v test_review_crop
```

Synthetic-only cases use ICAO's published fictional example as a plain text
crop, a corrupted version, blank/malformed crops and an ordinary opaque
synthetic QR. The tests do not create or process actual identity cards,
passport images, Aadhaar numbers, or any customer data. Rust tests cover
strict grammar/calendar, privacy canaries, keyed replay and tenant access.
Small smoke tests are not representative >99% MRZ/QR decode accuracy.

Remaining: licensed trained MRZ/ID fields and real barcode/issuer-specific
signature parsing, input crop/orientation and calibrated quality/tamper
rejection, tenant-authenticated R39/R19/R08/R38 integration, operator key
rotation and historical retention procedure, independently approved held-out
accuracy and privacy testing. No deployment or KYC decision.
