# R34-F10: local R38 integration boundary

The WAL adapter is a **routing planner**, not a provider executor. The
`loopback_provider` module is an opt-in, blocking OpenAI-compatible transport
for trusted server composition. It is not the canonical OWN-04 contract or
a public HTTP route. Configure the numeric loopback port, exact chat model,
system prompt, block/redact policy, estimated budget and response cap on the
server; do not deserialize this policy from a user request.

The transport sends only a system message and the user text after screening
both complete messages. It also screens the returned text. No arbitrary URL,
proxy, redirect, caller headers, automatic retry or caller-supplied model
mapping is supported. It admits one in-flight dispatch per instance, bounds
request/response bytes and time, rejects malformed replies and never logs
provider error bodies. A localhost service must be separately trusted;
the router cannot establish whether that service relays data elsewhere.

The credential/labeled-PII scanner is heuristic, not a general DLP solution.
The static planning cost and quality estimates are not billing receipts,
tokenizer counts, commercial model license attestations or actual accuracy.
Do not expose the module until tenant authorization and server-owned
configuration, canonical OWN-04, durable usage and idempotency, and live
provider approval are wired. The fixture tests use synthetic text and a
disposable HTTP listener; they do not call a real model or provider.

Run from the repository root:

```sh
cargo fmt --check --manifest-path ai/router/Cargo.toml
cargo clippy --locked --manifest-path ai/router/Cargo.toml --all-targets -- -D warnings
cargo test --locked --manifest-path ai/router/Cargo.toml
python scripts/ci/test_r34_f10_contract.py
```
