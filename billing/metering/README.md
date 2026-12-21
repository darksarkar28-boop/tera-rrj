# Authoritative billing estimates

`reconciliation::estimate_from_ledger` reads the foundation usage ledger with a
tenant ID and pricing policy resolved by the authenticated application. It takes
no metered-units argument and cannot charge or mutate the ledger. Billing windows
are half-open (start inclusive, end exclusive) in UTC epoch milliseconds. Usage
sums stay in integer form; overflow or a DB failure is an error, not zero usage.
The estimate excludes obsolete F20 preview bookkeeping rows. Existing WAL routes
are local previews, not entitlement decisions; they no longer write usage entries.

Use a dedicated hostname-verified TLS connection with only schema access and
`SELECT` on the shared ledger. Do not use the billing estimate to admit jobs:
foundation #3 owns admission, quota and deduplicated charges. The library does
not verify a tenant membership itself; an authenticated host must bind tenant
and effective pricing before dispatch. Do not expose old preview CRUD as a
production endpoint.

For a disposable test only: apply the foundation migrations, seed
`tests/ledger_fixture.sql`, and point `TERA_RRJ_TEST_BILLING_DATABASE_URL` at a
read-only fixture account. Supply the disposable server CA to the platform TLS
trust store (or `SSL_CERT_FILE` on the Linux test runner), then run:

```sh
cargo run --manifest-path billing/metering/Cargo.toml --example disposable_ledger_check
```

This is not an invoice, a Stripe meter event, or a payment flow. Production still
needs tenant-owned customer and versioned plan lookup, a signed and idempotent
provider event path, self-serve checkout/portal, authenticated UI, performance
evidence, and end-to-end reconciliation with Stripe test mode.
