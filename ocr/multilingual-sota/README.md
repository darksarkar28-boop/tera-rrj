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

## Pinned PaddleOCR ONNX line recognition and real CPU fallback

`recognize_line.py` is the opt-in primary router for **one upright text line**,
not a full-page detector. It uses the official Apache-2.0
[PaddlePaddle PP-OCRv6 small ONNX](https://huggingface.co/PaddlePaddle/PP-OCRv6_small_rec_onnx)
for Chinese (simplified and traditional), Japanese and English, and official
PP-OCRv5 language heads for
[Devanagari](https://huggingface.co/PaddlePaddle/devanagari_PP-OCRv5_mobile_rec_onnx),
[Tamil](https://huggingface.co/PaddlePaddle/ta_PP-OCRv5_mobile_rec_onnx),
[Arabic](https://huggingface.co/PaddlePaddle/arabic_PP-OCRv5_mobile_rec_onnx)
(including attempted Urdu recognition) and
[Korean](https://huggingface.co/PaddlePaddle/korean_PP-OCRv5_mobile_rec_onnx).
PP-OCRv6's official language set does not cover all these scripts. Explicit
Hindi+English mixed lines use the Devanagari alphabet; unsupported mixes
or Punjabi use the verified Tesseract fallback. The [upstream recognition
processor](https://github.com/PaddlePaddle/PaddleX/blob/release/3.7/paddlex/inference/models/text_recognition/processors.py)
specifies 48px height, aspect-preserving resize, zero padding and CTC
decoding. This adapter uses a bounded grayscale ink crop, verifies model
and character-dictionary config bytes before loading, and decodes the CTC
probability tensor (including repeated character collapse and space).
Arabic visual order is converted with the upstream bidi approach.

Provision models and Python 3.12 x86-64 Linux wheels **before** inference:

```sh
python3.12 -m venv .onnx-venv
.onnx-venv/bin/pip install --only-binary=:all: --require-hashes -r requirements-onnx.txt
.onnx-venv/bin/python provision_onnx.py onnx-models
.onnx-venv/bin/python recognize_line.py --onnx-models onnx-models --models models \
  --language hin --language eng < line.pgm
```

The manifest pins each official model's full revision, ONNX SHA-256 and
inference.yml SHA-256. ONNX Runtime executes only the verified binary bytes
with the CPU provider, a 2 GiB address-space limit, 20 CPU seconds and
25-second parent timeout. No runtime model download. Model integrity or
partial-install faults do not silently fall back. A missing primary,
unsupported language mix or uncertain/unavailable inference triggers the
separately pinned Tesseract worker; response identifies the actual engine
and fallback reason. Mean selected-token probability below 0.80 is an
uncertainty heuristic, not independent accuracy evidence. Output text is
not retained by this adapter; this does not constitute a hardened
network-isolated deployment. No automatic page segmentation, R38/R39/R19/R24
authentication, PaddleOCR-VL, Indic vLLM or lexicon beam search is implemented.

The same ten synthetic fixtures now exercise all five primary ONNX model
families and actual fallback, reporting independent CER. The measurements
are not a substitute for representative held-out document evaluation or
the roadmap's production acceptance target.

## Full raster page detection (bounded single column)

`recognize_page.py` adds actual
[PP-OCRv6 small text detection ONNX](https://huggingface.co/PaddlePaddle/PP-OCRv6_small_det_onnx)
to the same installer/manifest. It uses the upstream model's ImageNet
normalization and DB probability-map threshold/score, then extracts bounded
axis-aligned geometry with OpenCV, expands regions and maps their coordinates
back to original image pixels. Closely spaced same-baseline regions are
joined; visibly separated columns, overlapping ambiguous rows, rotated
wide regions and vertical geometry are refused rather than guessed.
This is a conservative axis-aligned subset of polygon DB postprocessing,
not full layout analysis. The page is constrained to upright single-column
text and explicit trusted language hints. Missed or faint text may not
be detected; the result is not proof of completeness.

The installer now verifies the detector model and its configuration along
with all five recognition models; the wheel lock includes OpenCV Headless.
Use the same provisioning commands as the line recognizer, then:

```sh
.onnx-venv/bin/python recognize_page.py --onnx-models onnx-models --models models \
  --language chi_sim --language jpn --language eng < page.pgm
```

A single grayscale P5 raster is capped at 12M source pixels, a 960px model
side, 256 detector regions and 12 output lines. Detection runs under CPU,
address-space and wall limits, and each selected crop uses the verified
line router with a whole-page deadline (75 seconds). A failed or timed-out
child terminates its process group and the page emits no partial JSON.
Results contain source dimensions, detector revision, ordered source-pixel
`bbox_xyxy` rectangles, line text and actual recognition engine/fallback
reason; no named document files are written. No model fetch occurs during
inference. Missing/tampered detector artifacts fail; no fake boxes or
unverified detector fallback are used.

GitHub's independent page fixtures render three multi-line Hindi,
Chinese/Japanese/English, and Punjabi pages without supplying line region
metadata. The test measures character errors and box overlap with authored
source rectangles and exercises actual unsupported-layout, blank, invalid
and missing/tampered detector failures. These synthetic fixtures are
separate from the ten same-line CER cases and are not evidence of the
representative document SLA. Arbitrary page layouts, perspective correction,
full PDF ingestion, automatic script estimation, secure hosted execution
and R38/R39/R19/R24 contracts remain separate production integration work.

## Local scanned PDF page ranges

With system Poppler tools (`pdfinfo`, `pdftoppm`) installed, provision the
same models and run:

```sh
.onnx-venv/bin/python recognize_pdf.py --onnx-models onnx-models --models models \
  --language hin --first-page 1 --last-page 3 < scan.pdf
```

The adapter checks the actual page count and refuses encrypted or malformed
inputs, documents over 16 MiB or 1000 pages, and ranges larger than three
pages. Each selected page is rasterized to grayscale at at most 1600 pixels
on the long side, then processed by the real detector and line router.
Output groups lines by one-based page number, identifies the next page for
pagination, and explicitly uses top-left **rendered raster pixels**, not
PDF points. The same language hints apply throughout each selected range.
Poppler subprocesses have CPU, address-space, anonymous output-file and
wall-time limits; the range has a 180-second deadline. If any selected
page fails (including blank/unsupported geometry), no partial JSON is
returned. This adapter creates no named document or raster file.

Hosted fixtures use a generated multi-page image-only PDF, compare actual
returned lines with independent labels, exercise a noninitial range and
verify failure atomicity. This is a local PDF adapter, not streaming gRPC,
native/vector-text extraction, an externally sandboxed PDF parser, or
guaranteed zero-retention. Untrusted PDFs require hardened OS isolation for
hosted use. Layout, script selection, representative accuracy and
authenticated production integration remain outstanding.

## Optional operator-provisioned CTC line lexicon

Pass `--lexicon lexicon.json` to the line, page, or PDF adapter. The JSON
file is a bounded array of distinct NFC full-line words or phrases (up to
64 entries of 128 Unicode code points; at most 16 KiB). This is a
domain-specific, operator-approved vocabulary, not a dictionary generated
from the evaluated documents. Candidates must tokenize unambiguously
using the verified primary model alphabet. Nonmatching entries do not
force output. Beam search keeps at most 16 prefixes and tracks the
separate blank and nonblank CTC alignment masses, including repeated
tokens. Complete candidates within two token edits of greedy are rescored
using the exact CTC forward algorithm, and replace greedy only if the
actual sequence probability is at least 1.25 times larger. This ratio and
the existing greedy mean-token confidence floor are heuristic safeguards,
not calibrated confidence or proof of correctness.

Ordinary decoding remains unchanged without the option. Each result
reports `lexicon_status`; visual-order Arabic/Urdu recognition and the
Tesseract fallback do not apply the lexicon. No lexicon data is echoed.
Use only trusted vocabularies: a biased or incorrect lexicon can still
produce wrong text. Tests compare exact sequence mass with exhaustive
CTC alignments, exercise replacement and nonreplacement on controlled
probabilities, reject malformed files and run an opt-in real model
recognition case. This does not establish improved CER on representative
rare-ligature documents, automatic script routing or production SLA.
