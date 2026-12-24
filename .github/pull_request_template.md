## Summary
<!-- Describe the exact features or fixes delivered. -->
Part of #1 (<!-- e.g., R34-F01..R34-F05; NEVER write Closes #1 / Fixes #1 / Closes #2 / Fixes #2 -->)

## Acceptance Evidence
| Requirement / Feature | Implementation Files | Persistence / Migration | Auth & Tenant Isolation | Mounted UI / Contract | Verification Command & Result |
| :--- | :--- | :--- | :--- | :--- | :--- |
| | | | | | |

## Negative-Case & Before-Fix Proof
- **Unauthenticated / Spoofed-Header Request (`401`)**: <!-- Exact test name & observed status -->
- **Cross-Tenant / Insufficient-Role Request (`403`)**: <!-- Exact test name & observed status -->
- **Validation / Cyclic DAG / Optimistic Conflict / Rate Limit (`400`/`409`/`429`)**: <!-- Exact test name & observed status -->

## Exact Verification Commands & Results
```text
# Paste exact formatter, linter, typecheck, test suite, and verify-pr-evidence.mjs outputs
```

## Mandatory 8-Item Checklist
- [ ] Real persistent storage + `IF NOT EXISTS` SQL migration wired (zero volatile in-memory Map adapters in production routes)
- [ ] Real cryptography only (`SHA-256`/`HMAC-SHA256`/`BLAKE3`/`AES-256-GCM`, constant-time verify; zero FNV-1a/MD5/hardcoded secrets)
- [ ] Centralized `core/auth` guard enforced on all routes (zero spoofable `x-actor-roles`/`x-actor-permissions`/`x-token-tenant` headers)
- [ ] Dedicated validated REST route + exact roadmap slug alias mounted per feature (`400`/`401`/`403`/`409`/`429`/`200`/`201`, `Cache-Control: no-store`)
- [ ] Mounted interactive CRUD UI page wired via authenticated `fetch()` (loading, empty, error, degraded, success states)
- [ ] Positive AND negative regression tests passing (`0 failed`, `0 skipped`) with JSON report verified by `scripts/ci/verify-pr-evidence.mjs`
- [ ] Formatter (`cargo fmt --check`), strict linter (`cargo clippy -D warnings`), and contract tests pass with 0 warnings
- [ ] Master tracker safety verified (`Part of #1` / `Part of #2` only; incomplete PRs remain in Draft)
