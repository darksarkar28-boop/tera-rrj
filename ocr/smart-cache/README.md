# R34-F55 smart OCR cache

The branch previously contained only a failing structural test. This crate
is a PostgreSQL-backed page-result cache for trusted R43/R03 worker integration.
It reuses foundation migration 0018 and the shared `PgFeatureStore::create_metered`
transaction, rather than adding duplicate usage accounting to the placeholder
batch11 cache tables.

- Actual page bytes are SHA-256 hashed; a domain-separated HMAC key binds the
  tenant, authorized access-scope revision, model/config/schema artifact hashes,
  key epoch and TTL. Cross-tenant and stale-policy results cannot share a key.
- Result bytes are encrypted with per-tenant derived AES-256-GCM keys, fresh random
  nonce, and associated data binding tenant, scope, generation and expiration.
- PostgreSQL advisory transaction locks serialize a cache generation across
  replicas; a competing request receives 429 and can retry. The successful
  publication and its one-credit usage ledger entry commit together. Cache hits
  do not call the OCR function or write usage. Failed quota admission rolls
  back both state and usage.
- TTL uses the database clock and fixed generations, with a maximum rather than
  guaranteed minimum lifetime. An expired generation cannot be returned as a
  hit. Bounded tenant maintenance scrubs its ciphertext from active state
  while preserving usage history. This does not erase historical DB WAL/backups.
- When caching is disabled, the supplied worker executes without any cache
  digest, read, write or cache billing. The caller must meter that work.
  This does not establish the worker's own zero-retention behavior.

Do not pass an untrusted client's tenant, ACL revision, cache policy, model
hashes or encryption key into this interface. Use separately bounded pools
with mandatory verified TLS, explicit server-owned key provisioning and a
bounded OCR worker deadline shorter than the 30-second lock lease. The worker
must still enforce pre-compute quota admission and end-to-end request
idempotency; an interrupted publication can require recomputation. The cache only meters successful publication. Each tenant/backend namespace has a server-configurable retained-entry cap
(default 256, maximum 4096); a tenant advisory lock prevents concurrent
misses from exceeding it. Expired entries count until maintenance. Actual
scheduled maintenance, R43/R03 auth, and representative 30% repeat-bill
savings remain production acceptance tasks.

The default suite tests identity, encryption and disabled-cache operation.
An optional S3-compatible backend accepts an operator-configured private
AmazonS3 client; it uploads only the exact encrypted AEAD payload using
conditional create, authenticates the compact PostgreSQL pointer with HMAC,
and verifies object length/digest before decryption. Pointer IDs do not
contain raw tenant/document details. It uses an independent namespace per
bucket/policy, bounds response bytes and object I/O time, and deletes confirmed
unpublished objects on quota rollback and authenticated expired objects
during maintenance. Ambiguous upload/commit failures may leave orphan
ciphertext: configure a lifecycle longer than the maximum cache TTL plus
a safe grace interval, separately from referenced-object cleanup. Do not
use request-provided endpoints, credentials or bucket names. Actual
credential/IAM policy, service TLS and lifecycle must be configured and
verified by the deployment owner.

The dedicated PR workflow runs the live-db tests against disposable
PostgreSQL 17 and the checked-in foundation migrations plus the loopback
Moto S3 HTTP protocol emulator. This is not an AWS or R2 production test. It tests independently managed
replicas, cache/ledger atomicity, tenant and ACL isolation, model/schema
invalidation (schema exercised in live fixture), zero-credit hits, encrypted
persistence, bypass and tenant-scoped expiry cleanup. A fixed five-request
synthetic workload (three distinct pages and two repeats) independently
checks the shared ledger for 3 instead of 5 credits, or 40% savings in
that fixture only. No customer data or real object-store credentials are used.
