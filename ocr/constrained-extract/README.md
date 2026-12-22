# R34-F47: local structured extraction

This opt-in CPU adapter extracts actual typed values from page-ordered OCR
lines containing explicit `label: value` pairs. It does not run an LLM,
vLLM, Outlines or GBNF decoding. It compiles a restricted set of flat
closed Draft 2020-12 JSON Schema objects and selects only schema-permitted
values. The hash-pinned [jsonschema](https://python-jsonschema.readthedocs.io/en/stable/validate/)
validator checks the actual serialized result independently. Unsupported
keywords, nested schemas, arbitrary regexes, references and extra object
keys are rejected, rather than silently accepting an unsupported schema.

Provision Linux x86-64 CPython 3.12 wheels before processing:
```sh
python3.12 -m venv .venv
.venv/bin/pip install --only-binary=:all: --require-hashes -r requirements-schema.txt
.venv/bin/python extract_schema.py --schema schema.json --policy policy.json < ocr-lines.json
```

Example trusted operator schema:
```json
{"type":"object","additionalProperties":false,"required":["quantity","email"],"properties":{"quantity":{"type":["integer","null"],"minimum":1},"email":{"type":["string","null"]}}}
```
Example trusted operator policy:
```json
{"fields":{"quantity":{"release":true,"labels":["Quantity","Qty"]},"email":{"release":false,"labels":["Email"]}}}
```
Example OCR input:
```json
{"lines":[{"page":1,"text":"Quantity: 3"},{"page":1,"text":"Email: sample@example.invalid"}]}
```

The output envelope contains schema-validated `data` (in this case
`{"quantity":3,"email":null}`), a schema digest and per-field status,
bounded confidence heuristic and page/line ordinal evidence for released
values. Exact label matches receive 0.9; unresolved/conflicting values
receive 0.0 and review. The heuristic is not calibrated. Only exact
explicit aliases (NFC/casefold/collapsed whitespace) are matched.
Conflicting duplicates, invalid typed values, missing values and obvious
identifier patterns yield null where schema permits, otherwise omission
if optional. A missing required non-null field causes failure with
no partial result. Whole-object validation always follows serialization.

Policy is distinct from schema, must classify every field, and defaults to
no extraction on invalid/missing configuration. Nonreleased fields are
never processed into candidate values; they are null/omitted and cannot
be overridden by OCR content. A limited additional identifier-pattern
guard is conservative, not full PII/PHI detection. A trusted
authorization boundary must supply release decisions and document scope;
never let an untrusted caller choose the policy. No runtime network or
named document/output persistence, no source-bearing errors. This is
not hardened memory isolation or a guaranteed zero-retention system.

The legacy Rust metadata service now exposes `metadata_only` /
`metadata_only_degraded` with schema_valid, pii_schema_mask_enabled and
sla_met false because it does not invoke any extractor. Numeric metrics
on that legacy response are caller estimates, not measured output.
R38 vLLM constrained decoding, canonical R20/R38 schema routing and
trusted policy, real DLP, authenticated endpoints and representative
independent >96% field F1 acceptance remain outstanding.

## Optional local grammar decoding (CPU)

For the opt-in second-stage decoder, provision the official Apache-2.0
Qwen2.5-0.5B-Instruct-GGUF Q4_K_M model at revision
`9217f5db79a29953eb74d5343926648285ec7e67` (491400032 bytes,
SHA-256 `74a4da8c9fdbcd15bd1f6d01d621410d31c6fc00986f5eb687824e7b93d7a9db`)
and the official llama.cpp b13608 Linux CPU archive
(SHA-256 `91f1e2d449bc003a04ead3b46397f687ee998b3e28fb02378af2edfbcb6ddebd`).
See the dedicated CI workflow for reproducible artifact provisioning. Keep
the verified runtime and model in operator-controlled read-only storage.
No artifacts are downloaded by the inference CLI.

```sh
python grammar_extract.py --schema schema.json --policy policy.json \
  --binary /operator/llama-b13608/llama-completion --model /operator/model.gguf < ocr-lines.json
```

This starts a separate CPU process per request with anonymous prompt,
schema and output descriptors (no socket or listening service), fixed
context, generation limits, output size and a subprocess deadline. Only independently typed release-approved
evidence is passed to the model; masked, unknown, sensitive-pattern and
conflicting values are not forwarded. The model generates an actual
JSON-schema-constrained object using llama.cpp's grammar sampler.
The separate validator checks the decoded JSON against the original
schema, then exact typed evidence grounding rejects inventions, omissions
and altered values. A failed model or incomplete output produces no
partial result and is not silently replaced by deterministic output.
The baseline deterministic CLI remains available explicitly.

This is a conservative **second-stage structuring** path, not an improved
semantic OCR extractor: it cannot recover fields absent from explicit
approved labels and inherits the baseline confidence heuristic. It is
not vLLM/Outlines, a production authorization boundary, calibrated
confidence, a hardened process sandbox, or proof of zero retention.
Production R38/R20 integration and representative extraction evaluation
remain open.
