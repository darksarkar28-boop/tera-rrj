# R34-F42 CPU tile scorer

This local worker exercises real ONNX inference without a GPU or network
service. Install `tools/requirements.txt` and pass a tightly packed
row-major grayscale raster (one byte per pixel), its width and height,
and a **trusted operator-provisioned** model with its approved SHA-256.
The CLI accepts only the `tile: float32[N,1,64,64]` to
`score: float32[N]` ABI; scores must be finite and within [0,1].

Input tiles are normalized ink intensity (white is zero) and edge tiles
are padded with white. Returned half-open pixel rectangles are clipped
to the source raster. `--batch-bytes` limits input tensor bytes per
inference call; it is **not** a cap on all runtime/model allocations.
Artifact bytes and raster size are capped separately. Do not give
untrusted users control of the model or expected digest. The test model
simply measures synthetic ink density and is not a layout classifier.

Run the fixture with `python ocr/vlm-cascade/tools/test_tile_inference.py`
after installing `tools/requirements-test.txt`. The production PDFium
rasterizer, trained DocLayout model, open-weight VLM/GPU adapter,
authenticated API and latency/table-accuracy targets remain separate.
