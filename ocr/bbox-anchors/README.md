# R34-F43 citation coordinates

The geometry module and local `project-anchor` CLI map an OCR rectangle
into the original source-page raster. Use top-left origin pixel
coordinates with half-open bounds. Supply both raster sizes and the
calibrated **OCR-to-source** affine transform in row-major order:
`[a,b,c,d,e,f]` means `x' = ax + by + c`, `y' = dx + ey + f`.
Use the inverse of the rasterizer's deskew/scale/crop transform, not its
forward transform or a standalone skew angle.

```sh
printf '%s\n' '{"source_size_px":[300,200],"ocr_size_px":[150,150],"ocr_box_px":[10,20,30,40],"source_from_ocr":[0.8,-0.6,100.25,0.6,0.8,40.25]}' |
  cargo run --locked --manifest-path ocr/bbox-anchors/Cargo.toml --bin project-anchor
```

The result gives the four source corners, an outward-rounded pixel box,
and an unrounded normalized envelope. Singular transforms or citations
outside the source raster fail rather than returning clipped or partial
anchors. Prefer the quadrilateral for highlighting a rotated text span.

This does not calibrate the renderer, authenticate document access, or
integrate the viewer or provenance ledger. The historic service's
caller-reported error does not establish real-page highlight accuracy.
