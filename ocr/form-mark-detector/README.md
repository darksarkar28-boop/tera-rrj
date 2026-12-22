# R34-F52 local image mark detection

`detect-marks` is a bounded CPU scanner for intact, upright form controls. It accepts **one canonical P5 grayscale raster** on stdin (`P5\nWIDTH HEIGHT\n255\n`, exact byte length), 16–3000 px per side, at most 2 million pixels. It calculates an actual Otsu foreground/background threshold, finds connected components and checks square-edge or round-annulus geometry. It inspects interior pixels for checked/unchecked/selected/unselected and abstains for ambiguous marks. It never claims a missing candidate proves a field is blank. Low contrast/uniform or unsupported scans require review; handwritten or touching outlines, rotated controls, graphical icons and text can be missed or mistaken for form controls. No RF-DETR model is loaded.

```sh
cargo run --locked --release --manifest-path ocr/form-mark-detector/Cargo.toml --bin detect-marks < form.pgm
```

An operator-approved template may also specify rectangular stamp/signature fields for actual ink inspection:

```sh
cargo run --locked --release --manifest-path ocr/form-mark-detector/Cargo.toml --bin detect-marks -- \
  --zone stamp 40 60 240 180 --zone signature 300 200 700 340 < form.pgm
```

These are template locations, not semantic predictions. The worker reports ink presence, blank or indeterminate, ignores a thin nearly full-width printed baseline near the bottom of a signature field, and refuses invalid or overlapping zones. It does not recognize stamp text, verify identity, validate a signature, or infer radio groups. Bounding boxes are half-open source pixel coordinates; the scanner also emits normalized control boxes and SHA-256 of exact raster bytes. No raw pixels or named output files are persisted by the worker. Inputs, components, marks and total template area are bounded; malformed input exits nonzero without JSON. All outputs explicitly require review. It does not claim the 98% accuracy or 30ms production SLA.

The legacy WAL service validates supplied metadata and radio-group constraints but does not dispatch a model, enhance images or measure detection accuracy; its output is labeled accordingly. Remaining work: real licensed ONNX detector for general document layouts, stamp/signature region localization, authenticated R43/R33 page/template/tenant plumbing, group semantics, review workflow and representative independent labeled scan accuracy/latency validation. The CI synthetic page fixture reports actual CPU runtime but is not representative acceptance evidence.
