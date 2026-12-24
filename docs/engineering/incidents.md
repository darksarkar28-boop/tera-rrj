# Engineering Incidents & Root-Cause Catalog (`tera-rrj`)

This catalog records concrete architectural, security, and CI defects identified during the Phase 0 repository audit and their permanent prevention controls.

## INC-001: Spoofable Identity/Role Headers & Unsigned Bearer Tokens in Early Prototype
- **Scope**: Early prototype auth enforcement (`feat/issue-1-r34-f01`, `core/adaptive/adaptive_multi_engine_confidence_router_adapter.rs`).
- **Root Cause**: The standalone prototype accepted unsigned `Bearer tenant:<id>:<role>` tokens and merged client-supplied `X-Auth-Roles` / `X-Token-Tenant` headers without cryptographic HMAC/signature verification or database-backed API key/session lookup.
- **Impact**: High — an untrusted client reaching the service directly could forge tenant identity or escalate roles via spoofable headers.
- **Permanent Prevention Control**:
  1. Replaced with centralized fail-closed `core/auth` (`tera-rrj-auth`) requiring persistent SHA-256 `X-API-Key` lookup, persistent SHA-256 `tera_rrj_session` cookie lookup, or HMAC-SHA256 signed `Authorization: Bearer` tokens verified against validated `TERA_RRJ_SIGNING_SECRET` (`>= 32` bytes).
  2. `scripts/ci/verify-pr-evidence.mjs` fails closed on any added production handler reading `x-actor-roles`, `x-actor-permissions`, `x-token-tenant`, or trusting unverified `x-tenant-id`/`x-actor-id`.

## INC-002: Missing Fail-Closed PR Evidence & Test Report Verification Gate
- **Scope**: `.github/workflows/` (baseline `434ff19337f9218b73d618d6aa3dcbcdcb3ab582`).
- **Root Cause**: Existing workflows validated Rust/Python/Node builds independently but had no unified required status check verifying PR template compliance, master-tracker `Part of #1`/`#2` safety, zero skipped tests, zero spoofable headers, and zero placeholder hashes.
- **Permanent Prevention Control**:
  1. Added hardened two-job `.github/workflows/tera-rrj-verification-gate.yml` with pinned commit-SHA actions, `step-security/harden-runner`, `permissions: contents: read`, and explicit `needs.policy.result != 'success'` gating.
  2. Added `scripts/ci/verify-pr-evidence.mjs` and `scripts/ci/verify-pr-evidence.test.mjs`.

## INC-003: Missing Mounted Interactive CRUD UI & Unbounded Lock Maps
- **Scope**: Early standalone service (`feat/issue-1-r34-f01`).
- **Root Cause**: Backend REST/SSE endpoints were shipped without a mounted interactive CRUD UI page, and per-key idempotency lock maps grew without eviction bounds.
- **Permanent Prevention Control**:
  1. Every 5-feature batch mounts an interactive HTML/JS CRUD console directly in the Axum application router wired via authenticated `fetch()`.
  2. Per-tenant circuit breakers, token-bucket rate limiters, and idempotency lock tables enforce explicit bounded capacity and tenant isolation.
