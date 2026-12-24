# R34-F48 local handwritten-line recognition

Opt-in bounded offline English-oriented upright line recognition on CPU:
`recognize_htr.py` runs the official Apache-2.0
[PaddlePaddle PP-OCRv5_server_rec ONNX model](https://huggingface.co/PaddlePaddle/PP-OCRv5_server_rec_onnx/tree/b70df217f4fd99d14f970bad092cebe7d74cc4d1).
Its model card explicitly includes handwriting support. This is not
olmOCR-2, a clinical fine-tune, or validated medical/legal interpretation.
Upstream's handwritten English exact-line accuracy is about 58%, not
clinical WER. Expect review; never use output to infer a medication,
dose, identity or signed legal intent.

Provision Linux x86-64 CPython 3.12 wheels and verified model files before
inference, using the pins in the dedicated CI workflow:
```sh
python -m pip install --require-hashes --only-binary=:all: -r requirements-onnx.txt
python recognize_htr.py --models /operator/f48-model --domain clinical_rx < cropped-line.pgm
```

Input is strict P5 grayscale (header lines P5, width height, 255), one
cropped upright line; bounded raster and resized width. Model and actual
alphabet YAML checked against pinned SHA-256 and exact size, consumed
from verified bytes. CPU provider only, one thread, disabled ONNX
telemetry, worker CPU/address-space/core-dump limits and timeout. No
runtime artifact download, named image files or source-bearing errors.
This is not proof of network isolation, HIPAA compliance or zero retention;
deploy behind an authorized local/VPC boundary and apply OS policy.

Output retains actual greedy CTC text, mean per-selected-token probability
(not calibrated confidence), review reason, and a nullable suggestion.
Blank/unsupported geometry returns a review with no text, low probability
triggers review, and **every clinical and legal transcription requires
human review**, irrespective of score. Independent WER is measured only
against known reference text, never estimated from caller metadata.
An optional operator-provisioned NFC JSON array of up to 32 short
whole-line lexicon phrases enables nearby uniquely tokenized suggestions
when exact CTC sequence mass exceeds greedy by 1.25x; competing near ties
are withheld. A suggestion never overwrites the observed transcription.

CI renders synthetic cursive-font phrases with Dancing Script (SIL OFL
1.1; upstream [font license](https://github.com/google/fonts/blob/f8dc91f6f13564fd038c60c02e82f305be8c551d/ofl/dancingscript/OFL.txt)).
Actual ONNX inference, blank/scribble review, invalid input/model rejection,
independent WER and exhaustive small CTC probability checks are tested.
Font-rendered text is **not** representative natural handwritten clinical
or legal data. No customer data or real prescriptions are used.

The existing Rust WAL service still records metadata, not actual
transcriptions; its statuses are `metadata_only` or
`metadata_only_degraded` and it cannot assert SLA, VPC compliance or
verified confidence. The historical digest name is retained for API
compatibility but binds request metadata, not source or transcription.
Remaining: R38/R39/R42 authenticated document and review integration,
licensed representative independent natural-handwriting corpus, actual
fine-tuned model/domain lexicons and measured <4.5% cursive WER.
