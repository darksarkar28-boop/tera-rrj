# R34-F51 chart extraction

The opt-in local Linux CLI extracts a restricted single-series vertical bar chart from actual RGB pixels; it does not accept caller-supplied tick strings, category names, or bar values. It accepts one canonical binary P6 PPM image (8-bit RGB, exact header `P6\nWIDTH HEIGHT\n255\n` and no extra bytes), 160–2400 pixels per side, at most 2 million pixels. Provide a crop containing just the chart, with its entire left/bottom axis and labels. Example:

```sh
python3 extract_bars.py --model /operator/models/eng.traineddata < chart.ppm
```

Operator provisioning: Tesseract 5, Linux prlimit, Python 3.12+ with memfd sealing, and Apache-2.0 English tessdata_fast from upstream commit `65727574dfcd264acbb0c3e07860e4e9e9b22185`. The model is SHA-256 checked and sealed before use. No runtime download, network service, or named document/result is used by the worker. OCI/OS-level network and memory isolation still needs to be applied in production.

The chart must have a white background, unique one-pixel black X/Y axes, visible black ticks (at least three, including endpoints), individually legible English single-token category labels and equally spaced rectangular solid-color bars reaching the baseline. Regular linear axes may have a nonzero baseline; numeric tick text must be simple signed decimal. Each bar top is projected onto the OCR-recognized linear scale. Output includes the original raster digest, raster-relative half-open plot/bar/label bounds, recognized ticks, row estimates, CSV and a **pixel uncertainty** estimate (1.5 pixels times scale, plus observed axis residual). That bound is conditional on correct OCR, not statistical confidence, and the output always requests human review. No authenticated page ID, durable crop URI, or measured production accuracy is claimed. Unsupported or ambiguous input returns nonzero and no JSON; no stacked, zero/missing, grouped, patterned, gridlined, line, pie, infographic, or nonlinear chart support is claimed.

The legacy Rust WAL lifecycle still stores supplied metadata, not extracted data. It reports unverified metadata, never asserts an accuracy SLA or verified crop storage. Real production R38/R37/R41 contracts, model-driven chart recognition, trusted crop/ACL provenance, supported complex charts and independent representative >93% numeric-axis accuracy remain open. Local and hosted tests use generated charts with independent numeric labels; synthetic results are not an accuracy benchmark.
