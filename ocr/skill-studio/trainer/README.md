# Local custom extraction adapter (R34-F64)

This is an actual CPU **LoRA field ranker**: Google [BERT-tiny L2 H128 A2](https://huggingface.co/google/bert_uncased_L-2_H-128_A-2/tree/12e6feda7b005864b03bd5f7f5b6a7d00f24c82e) (Apache-2.0, 4.4M approximate parameters). The SHA-256-pinned official safetensors, config, and WordPiece vocabulary are staged separately. The forward pass uses the two pretrained BERT layers, embeddings, normalization, attention and pooler. It first fits a scalar candidate-ranking head on 48 independent generic synthetic amount-due examples. Then it freezes pretrained weights and the source head and trains only rank-4, alpha-8 low-rank query/value matrices in both layers (4,096 parameters). No pickle, remote executable code, weight upload, runtime download, full-model fine-tuning or generative inference. This is not QLoRA, GRPO, vLLM integration, OCR or a general VLM extractor.

The task is single-field span ranking over already extracted ASCII English labeled lines (`Label: value`, 2–8 candidate lines). The model sees bounded WordPiece label tokens, **not field values**; inference copies the selected exact value span from the source. A trusted host must ensure the source already passed document authorization and R38/R16 review. The scope and expected dataset digest are operator-provided; this is not a substitute for R22 authentication or a consent service.

## Reproducible local test

Linux amd64 CPython 3.12, CPU PyTorch 2.10.0+cpu and safetensors 0.7.0 with hash-locked transitive wheels. The workflow stages official CPU PyTorch wheel separately from PyPI dependencies and verifies model SHA-256 before invoking training; no downloads within the trainer. See the workflow for exact staging. Model files remain outside the repository.

```sh
export R34_BASE_MODEL_DIR=/operator/verified/bert
python -m unittest -v test_studio
```

Only synthetic data is used by the test. Fifty independently constructed labeled forms form five template groups (40 training, 10 held-out). Exact duplicate normalized text, duplicate IDs, mismatched spans and normalized label-template overlap across groups are refused. The group split is deterministic, 20–50% holdout, and the held-out examples do not enter either training stage. The independent evaluator counts exact source-span TP/FP/FN, micro F1 on identical held-out examples for baseline and candidate. This fixture intentionally adapts generic amount-due semantics to the customer's hypothetical settlement label; it is easy, not representative. A zero baseline makes relative gain undefined; absolute percentage-point gain is reported separately. The local gate requires ≥50 total verified-by-operator samples, ≥40 train/≥10 held-out, candidate F1 ≥0.80 and ≥12 percentage-point improvement; this is measured on the same held-out set after fixed training, not a general business SLA. In the fixture there are 40 training samples, **not** 50 training samples.

## Trusted host workflow

Provide a private root directory (operator only), a fresh random 32-byte HMAC key in `R34_SKILL_SIGNING_KEY` (64 hex), and scope from the trusted launch context. Dataset JSON contains `scope`, `approval` (synthetic or operator-approved) and `documents`: each has `id`, `group`, `text`, `target_span` (half-open character offsets of exactly one whole candidate value). An independently approved manifest SHA-256 is required; the caller cannot substitute a dataset during training. Never train on customer data without separate explicit authorization, verified labels and approved retention. Bound 50–200 documents, 1 MiB dataset, 2 KiB text, fixed 24 epochs and 120-second adapter deadline, rank 4, 2 CPU threads. Use an external process/memory deadline and isolation for production; optional operator cancel file is checked during training and before artifact publication.

```sh
python studio.py --root /operator/private/skills --scope approved-scope train \
  --model /operator/verified/bert --dataset /operator/approved/dataset.json \
  --expected-dataset-sha256 "$APPROVED_DIGEST"
python studio.py --root /operator/private/skills --scope approved-scope promote \
  --artifact "$APPROVED_ARTIFACT" --expected-active none
python studio.py --root /operator/private/skills --scope approved-scope infer \
  --model /operator/verified/bert --document /operator/approved/input.txt
python studio.py --root /operator/private/skills --scope approved-scope deactivate \
  --expected-active "$APPROVED_ARTIFACT"
```

The actual safetensors bytes are SHA-256 sealed independently from the signed manifest (scope HMAC, base/vocab/head hashes, dataset fingerprint, train/held-out counts, metrics and gate). Content-addressed candidates publish atomically after validation. Explicit promotion uses a scope-bound signed active pointer and compare-and-swap; tampered files, another scope, and insufficient improvement refuse. Roll back by explicitly promoting a previously gate-passing artifact with the current digest as expected-active, or deactivate without deleting candidates. Inference is refused without a valid active artifact; no false promise that a fallback model ran. This local trusted-host implementation stores no raw training text in the artifact, but model privacy, secrets lifecycle, revocation, stronger near-duplicate detection, immutable independent evaluation service, R16/R22/R38 integration and real representative performance remain required. The legacy Rust route only records unverified metadata, never promotes or bills from caller F1 flags. Historical WALs remain intact.
