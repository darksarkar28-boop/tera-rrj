# Engineering Verification Standard (`tera-rrj`)

## 1. Local & CI Baseline Commands
Every branch targeting `main` MUST pass all of the following with **0 errors and 0 warnings**:

```bash
# Rust formatting, strict clippy, and unit/integration tests
cargo fmt --all -- --check
cargo clippy --workspace --exclude pdfocr-wasm --exclude pdfocr-napi --exclude pdfocr-python --all-targets -- -D warnings
cargo clippy --locked -p tera-rrj-auth -p tera-rrj-kernel --all-targets -- -D warnings
cargo test --locked -p tera-rrj-auth -p tera-rrj-kernel --all-targets

# Set TERA_RRJ_TEST_DATABASE_URL to a fresh disposable PostgreSQL database.
python3 -m pip install -r scripts/db/requirements.txt
python3 -m unittest discover -s scripts/db -p "test_*.py" -v
TERA_RRJ_DATABASE_URL="${TERA_RRJ_TEST_DATABASE_URL:?}" python3 scripts/db/migrate_postgres.py
for spec in auth:postgres kernel:postgres runtime:serve; do
  cargo clippy --locked -p "tera-rrj-${spec%:*}" --features "${spec#*:}" --all-targets -- -D warnings || exit 1
  cargo test --locked -p "tera-rrj-${spec%:*}" --features "${spec#*:}" || exit 1
done
cargo build --locked --release -p tera-rrj-runtime --features serve -j 2

# Python contract & model verification
python3 -m py_compile packages/python/pdfocr/models.py
python3 -m unittest discover -s scripts/ci -p test_check_stacked_features.py
# On a feature branch, use its real base ref and standalone manifest selection.
python3 scripts/ci/check_stacked_features.py "$(git rev-parse origin/prod/foundation-80pr)" "$(git rev-parse HEAD)" --head-ref="$(git branch --show-current)"

# Fail-closed PR evidence & diff verification gate
node --test scripts/ci/verify-pr-evidence.test.mjs
node scripts/ci/verify-pr-evidence.mjs --pr-body pr_body.md --diff branch.diff --test-report report.json
```

## 2. Exact 4-Layer 100% Production Completion Checklist
No feature in Issue #1 (`R34-F01..R34-F40`) or Issue #2 (`R34-F41..R34-F80`) is complete until all four vertical layers are implemented, wired, and verified:

1. **Layer 1 — Real Persistence & SQL Migrations**:
   - Normalized SQL DDL migration (`IF NOT EXISTS`, composite `(tenant_id, idempotency_key)` unique indexes, `ON DELETE CASCADE`) + real file-backed WAL / SQLite persistent repository classes.
   - Zero volatile in-memory `HashMap`/`Map` runtime adapters inside production API routes.
2. **Layer 2 — Complete Domain Logic & Real Cryptography**:
   - Real cryptography only: `SHA-256`, `HMAC-SHA256`, `BLAKE3`, `AES-256-GCM`, constant-time verification (`subtle::ConstantTimeEq`). Zero FNV-1a, MD5, or toy hashes.
   - Per-tenant isolation, per-tenant sliding-window circuit breakers (`5` failures / `30s`), per-tenant adaptive token-bucket rate limiters (`429`), `Idempotency-Key` deduplication, optimistic locking (`expected_version` -> `409 Conflict`), immutable usage ledgers, cascading deletes without resurrection, Kahn topological DAG cycle rejection (`400`), CloudEvents 1.0 envelopes, and SSE progress streams.
3. **Layer 3 — Real Server-Side Auth, Validated Env Secrets & Dedicated Routes**:
   - Centralized fail-closed `tera-rrj-auth` guard wired to persistent SHA-256 API key lookup + signed HMAC session lookup + validated `TERA_RRJ_SIGNING_SECRET` environment secret (zero hardcoded runtime secrets, zero spoofable `x-actor-roles`, `x-actor-permissions`, `x-token-tenant`, or unverified `x-tenant-id`/`x-actor-id` headers).
   - 1 dedicated validated REST route per feature PLUS exact roadmap slug alias routes enforcing `400`, `401`, `403`, `404`, `409`, `429`, `200`, `201` with `Cache-Control: no-store`.
4. **Layer 4 — Mounted Interactive CRUD UI & Positive/Negative Tests**:
   - Interactive HTML/JS CRUD console mounted inside the real Axum application router wired via authenticated `fetch()` (loading, empty, error, healthy/degraded, and success states).
   - Comprehensive positive AND negative automated regression tests emitting a JSON test report (`0 failed`, `0 skipped`).

## 3. Master Tracker Issue Safety Rules
- **NEVER** write `Closes #1`, `Fixes #1`, `Resolves #1`, `Closes #2`, `Fixes #2`, or `Resolves #2` in commits or PR descriptions.
- **ALWAYS** reference master tracker issues using `Part of #1 (<FEATURE_IDs>)` or `Part of #2 (<FEATURE_IDs>)`.
- Keep incomplete PRs in **Draft** until all 4 layers and all CI checks are 100% green.

## 4. Stacked PR checks

The Verification Gate requires four green jobs: policy, technical checks,
PostgreSQL integration, and the runtime container. Technical checks still
run when the PR checklist is incomplete; their success never overrides a
red policy gate. On pull requests the technical job also finds standalone
feature crates in the base-to-head diff, checks formatting and Clippy, runs
the crates' Rust tests, and runs the changed feature contract suites. Each
suite must execute at least one passing test with no skips or failures.

A `feat/r34-fNN-*` branch must include its standalone crate and
`scripts/ci/test_r34_fNN_contract.py` in the PR diff. These checks let each
feature keep its own manifest without conflicting edits to the root
workspace. A crate with a checked-in lockfile is tested with `--locked`;
otherwise the output explicitly reports that dependencies were resolved at
runtime. An isolated package/contract pass is not evidence of live routes,
real providers, production storage, or the UI. Feature branches need this
foundation workflow in their branch ancestry before receiving the check.
