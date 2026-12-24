# Standing Engineering & Verification Guide (`tera-rrj`)

All contributions to `darksarkar28-boop/tera-rrj` MUST satisfy the 4-layer exact-100% production standard documented in `docs/engineering/verification.md`:

1. **Real Persistence & SQL Migrations**: Normalized `IF NOT EXISTS` SQL DDL + real persistent WAL/SQLite/DB repositories. Zero volatile in-memory Map adapters in production routes.
2. **Real Cryptography & Tenant Isolation**: `SHA-256`, `HMAC-SHA256`, `BLAKE3`, `AES-256-GCM`, constant-time verification (`subtle::ConstantTimeEq`). Zero FNV-1a/MD5 or hardcoded runtime secrets.
3. **Centralized Fail-Closed Auth (`core/auth`)**: Real SHA-256 API key lookup, SHA-256 session cookie lookup, or HMAC-SHA256 signed Bearer token verified against `TERA_RRJ_SIGNING_SECRET`. Zero spoofable `x-actor-roles`/`x-actor-permissions`/`x-token-tenant` headers.
4. **Mounted Interactive CRUD UI & Full Tests**: Interactive CRUD console mounted in the Axum router + positive/negative tests passing with JSON report validated by `scripts/ci/verify-pr-evidence.mjs`.
5. **Master Tracker Safety**: Always use `Part of #1` or `Part of #2` — never `Closes`/`Fixes`/`Resolves` on master trackers.
