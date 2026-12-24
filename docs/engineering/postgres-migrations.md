# Deploy the foundation database schema

Use PostgreSQL 17 and Python 3.12 or newer. Run as a deployment role allowed
to create the dedicated `tera_rrj` schema and its objects in the target database.
Supply `TERA_RRJ_DATABASE_URL` through the deployment secret store, not as a
command-line argument. For external database connections, require TLS with
server verification and configure the trusted CA.

```sh
python -m venv .venv
.venv/bin/python -m pip install -r scripts/db/requirements.txt
.venv/bin/python scripts/db/migrate_postgres.py
```

The runner applies the checked-in auth and kernel migrations in one transaction.
A database advisory lock prevents two launches from applying migrations at the
same time. An applied file's checksum is permanent: add a new, sequential file
instead of editing history. A failure rolls back the entire pending batch.
A non-empty schema without a migration ledger needs a reviewed adoption plan;
the command will not treat existing tables as automatically compatible.

This command provisions the schema only. It does not import WAL or JSON records,
grant application roles, or switch running services to PostgreSQL. Application
roles should not own this schema or be able to modify the migration ledger.

To run the migration integration tests, set `TERA_RRJ_TEST_DATABASE_URL` to a
disposable PostgreSQL database and run:

```sh
.venv/bin/python -m unittest discover -s scripts/db -p 'test_*.py' -v
```

## Using the PostgreSQL auth store

Enable the `postgres` feature on `tera-rrj-auth` and construct a
`tera_rrj_auth::pg::TlsPgAuthStore` with the application role's database URL
and a bounded pool size. The default constructor requires TLS and verifies the
server hostname against the operating system trust store. Use an application
role with only the necessary read/write rights to the auth tables. Database
lookups fail closed; credential write errors are returned to the caller.
The existing `AuthStore` interface is synchronous, so async servers should
call it in a bounded blocking worker rather than on a reactor thread.

Wiring an application to this store is a separate step from deploying the schema.
The migration command does not copy credentials out of the file-backed store.

## Using the PostgreSQL usage ledger

Enable the kernel crate's `postgres` feature to use `TlsPgUsageLedger`. It
requires TLS and verifies the database hostname. Configure one nonnegative
`tera_rrj_usage_quotas.max_units` per tenant before charging. An absent quota
rejects new charges. The application role needs SELECT and INSERT on
`tera_rrj_usage_ledger` and SELECT on `tera_rrj_usage_quotas`; it should not be
able to update or delete usage. Grant the required schema USAGE separately.

Quota administrators should acquire
`pg_advisory_xact_lock(721836, hashtext(tenant_id))` with the target tenant
bound as a parameter in the same transaction as a quota change. This orders
quota changes with active charges. All workers should charge through the new
ledger and use the same stable job ID for retries, not write ledger rows directly.
Stop and reconcile any pre-existing duplicate tenant/feature/job charges before
applying migration 0017; the unique index deliberately refuses to discard data.
No file-based usage is imported, and feature services still need wiring.

## Using PostgreSQL feature state

Migration 0018 adds the shared lifecycle store. Use `TlsPgFeatureStore` in
the kernel crate's `postgres` feature and bind it to a stable feature ID.
Pass only the tenant resolved by authenticated application code. The store
namespaces IDs and idempotency keys by feature and tenant, rejects conflicting
replays, uses row locks for versioned updates, and retains soft-delete
tombstones. Reads return explicit database failures rather than empty results.
List calls are bounded and use the last record ID as their next cursor.

The application role needs schema USAGE and SELECT, INSERT, and UPDATE on
`tera_rrj_feature_state`, not DELETE. This does not provision feature-specific
extensions, migrate WAL files, or make a state write and a quota charge one
transaction. Wire callers and migrate data before changing production storage.

## Opt-in HTTP runtime

Deploy the schema first, provision a least-privilege runtime role, and keep
credential provisioning in a separate trusted process. The HTTP runtime needs
to read the auth and usage tables and read/insert/update feature state; it does
not need to change auth records, set tenant quotas, or delete database rows.

Set `TERA_RRJ_DATABASE_URL`, `TERA_RRJ_SIGNING_SECRET`, and
`TERA_RRJ_ENABLED_FEATURES` (a comma-separated feature allowlist).
The process defaults to `127.0.0.1:8080`; keep it behind a TLS-terminating proxy.
PostgreSQL TLS and hostname verification are required and use the host trust store.
Start it with:

```sh
cargo run --locked -p tera-rrj-runtime --features serve
```

The API serves POST `/api/v1/features/{feature}/state`, GET/PUT/DELETE
`/api/v1/features/{feature}/state/{id}`, and GET `/api/v1/usage` using
explicit API-key or bearer credentials. POST requires an `Idempotency-Key`
and JSON with `id` and `payload`. PUT requires `version` and `payload`.
For DELETE, supply the revision from the last successful read or write, for
example `DELETE /api/v1/features/smoke/state/one?version=2`. A missing, zero,
duplicate or malformed version returns 400. A stale writer receives 409
without changing the record. Inspect the latest version and ask the user to
confirm again before retrying. A successful delete returns 204, preserves
charged usage and prevents resurrection by replay. Missing, already deleted
and other tenants' records return 404 to an authorized writer.

Deploy the console and API together. Update external clients to send the
version before upgrading servers, drain old writers during the switch and
preserve query strings at the proxy. Older servers ignore the precondition,
so disable deletes at the proxy during any mixed-version rollout or rollback.
No database migration or environment change is needed for this contract.
The tenant is derived from the verified credential, never from the body.
Cookie-only authentication is not enabled on this API. The usage route reports
recorded usage. A new state record consumes one unit atomically. Replays and
state edits incur no extra charge. Production features still need their own
routes and quota charging. The existing PdfOcr CLI is unchanged.

### Rotating bearer keys

Set `TERA_RRJ_BEARER_KEYRING_FILE` to an absolute path published by your
secret manager if you want live bearer-key rotation. When configured, an
unavailable or invalid file fails bearer verification closed; the runtime does
not fall back to the static secret. Store the file in a trusted directory and
on Unix use permissions such as 0400, 0440, or 0600. Publish complete updates
atomically, not by overwriting the live file in place.

The JSON object has `active_key_id` and `keys`. Each key has an `id` and
`secret_b64url` (at least 32 randomly generated bytes encoded using base64url
without padding). Only the active key omits `verify_until_ms`; every other key
requires a Unix millisecond verification deadline. The library issues v2
bearers for up to 15 minutes. To transition from legacy tokens, an optional
`legacy` object names `key_id` and an independent `verify_until_ms`.
Omit that object to reject legacy tokens.

For a multi-replica roll, first distribute the future key in verify-only mode
and confirm all verifiers have the updated file. Then activate the new key
for issuance and give the previous key a short overlap deadline. Remove it
after the deadline. If a key is compromised, remove it without an overlap.
Issuers should use `BearerConfig::from_env().sign(...)`; the HTTP API does not
expose token minting. The secret manager still owns distribution, auditing,
and rotation cadence; this runtime only consumes its projected file.

### Backup and isolated restore rehearsal

The packaged CI test takes a logical backup of the foundation schema on
disposable PostgreSQL and restores it transactionally into a second fresh
cluster with its own TLS certificate and database passwords.
It checks migration checksums, then uses the packaged runtime over verified
database TLS to check versioned state, tenant isolation, quota accounting,
idempotent replay and revoked credentials. A restore-only update proves the
runtime did not accidentally reconnect to the source database.

CI recreates the required low-privilege login roles with fresh passwords,
restores the schema ACLs, and checks that the operator cannot delete audit
records. A real recovery also needs independent provisioning for login
roles, credentials, TLS roots and signing-key references: the schema archive
does not contain these. Validate restored ACLs before allowing access. Restrict and encrypt backups using the approved
backup system. Restore into an isolated target, validate with scoped test
credentials and record recovery duration and recovery point before any
cutover. This rehearsal does not establish production RPO or RTO or replace a
full deployment recovery drill.
