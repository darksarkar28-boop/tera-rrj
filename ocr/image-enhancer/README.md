# R34-F59 real grayscale preparation

The standalone local Rust CPU entry point takes actual canonical P5 PGM
bytes (8-bit grayscale only, no arbitrary image decoders). It writes a P5
image to stdout and geometry/timing JSON to stderr:

```sh
cd ocr/image-enhancer
cargo build --locked --release --bin enhance-pgm
target/release/enhance-pgm < scan.pgm > enhanced.pgm 2> geometry.json
# Optional conservative symmetric 2D curl fit:
target/release/enhance-pgm --dewarp-2d < scan.pgm > enhanced.pgm 2> geometry.json
```

The pipeline samples actual local bright background percentiles; bounded
bilinearly interpolated gain reduces illumination differences without
binarizing. It estimates near-horizontal orientation with a sampled
dark-pixel projection search (±12°, reject weak/ambiguous peaks), and
resamples with fixed-point bilinear interpolation into an expanded canvas
so the source is not deliberately clipped. Unchanged pages preserve
their original bytes. Large-page row operations use at most four native
workers. Unsupported dimensions, bit depth, malformed inputs, or oversized
outputs fail before emitting an artifact. Input maximum 4096px per side /
12M pixels; output maximum 4096px per side / 16M pixels.

The optional 2D correction compares actual horizontal dark-pixel line
projections at five horizontal strips, requires strong unambiguous
correlations and a consistent symmetric quadratic fit, then applies a
bounded vertical displacement with interpolation and padding. Ambiguous
layouts return the deskewed result unchanged by this stage. This is not
general 3D surface reconstruction, and does not infer curl on arbitrary
multi-column or irregular documents.

## Coordinate contract

The report uses half-open edge pixel coordinates, top-left origin. For
affine-only results, `source_from_ocr: [a,b,c,d,e,f]` is the exact analytic
output-to-source matrix, compatible with #47's projection contract.
The raster sampler uses Q16 incremental coordinate coefficients and Q8
interpolation fractions, so sampling positions may differ slightly from
the analytic matrix (<0.04 px for the bounded row width). Expanded padding
maps outside the original raster and must not be cited. For nonlinear
results this field is **null**. `curl_inverse` supplies the measured
quadratic displacement and padding; apply it first, then
`deskewed_to_source`. The affine-only #47 projector cannot map curved output
directly; downstream integration must implement nonlinear projection or
leave curl disabled for citation workflows. Source/output BLAKE3 digests
bind the canonical grayscale raster bytes, and may be sensitive metadata.

The historic WAL service is explicitly metadata-only. It does not certify
actual grayscale preservation, enhancement latency or accuracy, or charge
new enhancement units. All binarization proposals are rejected for VLM;
the pixel worker always outputs grayscale. IDs are tenant/idempotency scoped.
The separate CLI is not authenticated or network-exposed and does not persist
raster files itself. Tenant source authorization, artifact retention and
billing integration remain deployment work.

## Verification

```sh
cargo fmt -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --all-targets
cargo test --locked --release release_full_page_timing -- --nocapture
cargo build --locked --release --bin enhance-pgm
python3 -m unittest -v test_enhance_pgm
```

Synthetic tests cover straight/rotated/shadowed/curved and malformed rasters,
nonlinear and affine mapping, byte-exact no-op, true grayscale levels and
actual Tesseract before/after character error rate on independently rendered
text. Full 2480×3508 synthetic shadow-and-rotation timing is measured in
release mode (including hashing, excluding CLI I/O). Both measurements
are smoke tests, not representative latency or +15% mobile OCR accuracy
acceptance.

Remaining: representative held-out mobile-scan corpus, validated <40ms/page
end-to-end CPU target, general 3D dewarp, calibrated photo/image input,
WASM build/runtime, authenticated R39 source/output and nonlinear #47
projection integration.
