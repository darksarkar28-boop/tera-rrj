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
