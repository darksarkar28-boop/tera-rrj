# R34-F45: offline multilingual CPU recognition

The local CPU fallback `recognize.py` performs actual Tesseract LSTM
recognition, separate from the existing Rust job/metadata service. It does
not pretend to be PaddleOCR-VL, PP-OCRv6, a vLLM model or a trained SOTA
recognizer. The upstream [tessdata_fast](https://github.com/tesseract-ocr/tessdata_fast)
model data is Apache-2.0, pinned to commit
`65727574dfcd264acbb0c3e07860e4e9e9b22185` (4.1.0 release).
The checked-in manifest pins SHA-256 for Hindi/Devanagari, Tamil, Punjabi,
Arabic, Urdu, simplified/traditional Chinese, Japanese, Korean and English.
No Surya or Chandra weights are used. See the upstream [data-file
documentation](https://tesseract-ocr.github.io/tessdoc/Data-Files) for the model
family and LSTM-only engine mode.

## Provision before inference

On Linux with system Python (memfd sealing support), util-linux and
Tesseract 5, download the model files during installation; verify every
file against `tessdata-fast.sha256`. For example from this directory:

```sh
set -eu
mkdir -p models
while read -r digest filename; do
  curl --fail --location --retry 3 \
    "https://raw.githubusercontent.com/tesseract-ocr/tessdata_fast/65727574dfcd264acbb0c3e07860e4e9e9b22185/$filename" \
    -o "models/$filename"
done < tessdata-fast.sha256
(cd models && sha256sum --check ../tessdata-fast.sha256)
```

The worker does not download weights at inference time. It verifies each
selected file, rejects symlinks and non-regular files, and loads the exact
verified bytes into write-sealed anonymous Linux file descriptors. The
private temporary directory holds model links only. Input is canonical P5
grayscale (header `P5\nWIDTH HEIGHT\n255\n`, then exactly width*height
bytes), a pre-cropped upright text block, at most 12 million pixels. Pick
one to three explicit language hints; mixed recognition runs all selected
models. The worker bounds model bytes, CPU, address space, output file size
and child wall time. Output is JSON with recognized NFC text, actual
fallback engine, model revision, languages and elapsed time. No caller
supplied confidence or accuracy becomes recognition evidence.

```sh
/usr/bin/python3 recognize.py --models models --language hin --language eng < block.pgm
```

No named document or output file is created by this adapter; it is not an
authenticated hosted sandbox, OS-level network isolation, guaranteed
zero-retention, or a primary-to-fallback router. Integration must supply
trusted language hints (R38), authenticated tenant-bound document access
and R39/R19/R24 transport, policy-controlled resource limits and primary
licensed ONNX/Indic model inference. The existing job service is not yet
wired to this worker.

## Independent CER

`cer.py` consumes a JSON array of labeled cases containing `id`,
`reference` and `prediction`. It calculates Levenshtein errors over NFC
Unicode code points with whitespace runs collapsed. It retains combining
marks, case and punctuation; insertions may give CER >100%. It reports
a reference-character-weighted corpus CER and per-sample counts without
echoing source text. An empty prediction counts as deletions; an empty gold
reference is invalid. Inputs and comparison work are bounded.

The dedicated GitHub workflow generates synthetic font-rendered text for
nine non-Latin languages and mixed Hindi/English, invokes the actual
worker and reports measured CER. Its smoke thresholds detect a failed or
unrelated recognizer, **not** the roadmap's <1.8% CER target. Model errors
on real complex pages and rare ligatures, representative held-out
corpora, lexicon beam search and the primary model pack remain outstanding.
