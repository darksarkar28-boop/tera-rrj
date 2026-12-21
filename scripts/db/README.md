# Foundation database operations

Install `python -m pip install -r scripts/db/requirements.txt` in an isolated
environment. Apply the schema with `python scripts/db/migrate_postgres.py`
against a dedicated database with a hostname-verified TLS connection. The
runtime and the importer both use the `tera_rrj` schema.

## Importing legacy file stores

Use a maintenance window before moving traffic to the PostgreSQL runtime.
Stop legacy writers and keep the new runtime stopped, take protected immutable
backups of the source files, and verify that the destination is the **empty
migrated** database you intend to use. Use a dedicated import credential and
provide its TLS root CA via libpq configuration (for example,
`PGSSLROOTCERT`); the importer enforces `sslmode=verify-full`. Pass the
destination in `TERA_RRJ_DATABASE_URL` through your secret manager. Do not put
credentials, source files or their contents in logs, issue descriptions,
shell history or version control.

```sh
python scripts/db/import_legacy.py \
  --auth /protected/backup/tera_rrj_auth_store.json \
  --state R34-F01 /protected/backup/f01.wal \
  --state R34-F02 /protected/backup/f02.wal \
  --usage /protected/backup/usage.wal \
  --quotas /protected/backup/quotas.json
```

Repeat `--state FEATURE WAL` once for each source feature. The legacy state
WAL does not embed a feature identifier: verify these mappings against your
deployment before importing. Supply the file types that exist; omit absent
ones. The quotas file is a JSON object mapping tenant IDs to integer
ceilings. Every tenant with recorded usage must have a quota that covers all
imported charges; include unbilled tenants who should be able to use new
features too. This is an offline in-memory import: size the operator host for
the full set of backups and use an isolated destination.

By default the command validates WAL checksums, replays state including
tombstones, and exercises real database inserts, then **rolls back**. Review
the counts and rerun the *same* command with `--apply` to commit. The import
preserves credential hashes, roles, revocations and expiry timestamps. It
does not import signing keys, reset quotas, or modify source files. It
rejects duplicate job charges and does not silently collapse them; resolve
any conflicting historical entries before retrying. Any previously
populated target table, schema mismatch, invalid snapshot or SQL error
prevents a partial import. The command does not merge live databases.

Before moving traffic, reconcile counts and verify expected auth, state and
usage against the new runtime. If verification fails, keep the old runtime
on the untouched source files; preserve the target for diagnosis and use a
new empty target for another attempt. If the database connection drops at
commit, inspect the target before retrying rather than assuming rollback.

## Runtime write quotas

Before enabling the HTTP runtime, configure an explicit `max_units` row in
`tera_rrj.tera_rrj_usage_quotas` for each tenant allowed to create jobs.
A new `POST /api/v1/features/{feature}/state` admits a job and charges one
server-defined unit in the same transaction. A missing or exhausted quota
returns `429 QUOTA_EXCEEDED` and leaves neither state nor a charge. The
request cannot set its own price. Replaying the same idempotency key and
payload returns the existing live record even at the ceiling. Reads and
updates are not billed by this foundation endpoint, and deletion does not
refund usage. This endpoint admits a state record; it does not execute a
domain engine or set that engine's pricing.

Keep quota changes under an operator role; the runtime needs read access to
the quota table, not write access. If an operator changes a ceiling while
the runtime is serving traffic, acquire the same transaction-scoped lock
before writing: `pg_advisory_xact_lock(721836, hashtext(tenant_id))`, where
`tenant_id` is the tenant parameter. Hold the lock through commit. A lower
ceiling never deletes or rewrites charges already committed.

## Deploying the opt-in HTTP service

Build `docker build -f Dockerfile.runtime -t tera-rrj-runtime .`. This
image is separate from the CLI image and runs as UID/GID 10001. Run the
migrations with a separate migration role before deploying the runtime.
Grant the runtime role schema usage, read access to auth credentials and
quota ceilings, read/insert access to the usage ledger, and
read/insert/update access to feature state. Do not give it schema-owner
permissions or quota-write access.

Supply `TERA_RRJ_DATABASE_URL`, `TERA_RRJ_ENABLED_FEATURES`, a
hostname-verified database CA, and `TERA_RRJ_BEARER_KEYRING_FILE` via
your deployment system. Mount the keyring **directory** read-only and give
the runtime group read access to the key file (for example mode 0640);
mounting only the file can hide atomic replacements. Verify the secret
manager actually projects new files before retiring an existing key.
Publish HTTP only through your trusted HTTPS ingress, or bind the
published host port to loopback. Probe `/healthz` for process liveness and
`/readyz` for service readiness. Both return `204` when available;
`/readyz` returns `503` on database failure, missing schema/read grants,
probe timeout, or exhausted worker capacity. The probe does not verify
write grants, credentials, or domain engines; exercise an authenticated
API call before promotion. Use multiple consecutive readiness failures
before removing a replica to avoid flapping on a brief capacity spike.
On Unix, SIGTERM (including container stop) stops accepting new requests
and lets in-flight requests finish; set an appropriate shutdown grace
period. Verify secret rotation and ingress in each real deployment.

### Optional operator console

Set `TERA_RRJ_ENABLE_CONSOLE=1` to serve `/console` on the runtime
origin. Leave it unset or set it to `0` to disable the console. Use
HTTPS (or loopback for local verification). The page uses a tenant API
key and the same authorization and quota checks as direct API calls.
The console itself does not store the key, send browser cookies, or
run OCR. Use **Clear session** before leaving the console open on a
shared workstation. This operator surface is not the public SaaS app.
