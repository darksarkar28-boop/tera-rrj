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

Before enabling the HTTP runtime, set a quota for each tenant allowed to
create jobs via the operator command below.
A new `POST /api/v1/features/{feature}/state` admits a job and charges one
server-defined unit in the same transaction. A missing or exhausted quota
returns `429 QUOTA_EXCEEDED` and leaves neither state nor a charge. The
request cannot set its own price. Replaying the same idempotency key and
payload returns the existing live record even at the ceiling. Reads and
updates are not billed by this foundation endpoint, and deletion does not
refund usage. This endpoint admits a state record; it does not execute a
domain engine or set that engine's pricing.

Quota changes use the same tenant transaction lock as admission. A lower
ceiling never deletes or rewrites charges already committed. Set the
ceiling to zero to stop new writes while keeping reads available.

## Tenant operator commands

Run the migrations first. Ask the database administrator to provision a
separate named operator login (one per accountable operator), then grant
it only these rights. Replace `rrj_operator` with that role:

```sql
GRANT USAGE ON SCHEMA tera_rrj TO rrj_operator;
GRANT SELECT, INSERT, UPDATE (revoked_at_ms, updated_at_ms)
    ON tera_rrj.tera_rrj_auth_api_keys TO rrj_operator;
GRANT SELECT, INSERT, UPDATE (max_units)
    ON tera_rrj.tera_rrj_usage_quotas TO rrj_operator;
GRANT INSERT (operation, tenant_id, target_id, change_ref, previous_limit, new_limit)
    ON tera_rrj.tera_rrj_operator_audit TO rrj_operator;
```

This is a trusted cross-tenant infrastructure login, not a tenant-facing
role. Keep it off the runtime host and do not grant ownership or inherited
database administrator privileges. Run commands from a trusted operator
host, with `TERA_RRJ_OPERATOR_DATABASE_URL` and `PGSSLROOTCERT` supplied by
the deployment secret store. The command always requires hostname-verified
TLS regardless of the connection string's SSL mode.

```sh
python scripts/db/manage_tenant.py generate-key --key-file /protected/acme-ingest.key
python scripts/db/manage_tenant.py register-key --tenant acme --key-id ingest-v1 \
  --actor ingest --role operator --key-file /protected/acme-ingest.key --reference OPS-123
python scripts/db/manage_tenant.py set-quota --tenant acme --units 100 --reference OPS-123
python scripts/db/manage_tenant.py revoke-key --tenant acme --key-id ingest-v1 --reference OPS-124
```

Use the generator (or a secret manager producing the same token format);
format validation cannot establish entropy. It writes a new 0600 file
rather than emitting a credential to stdout. Move the key to the tenant's
approved secret store, then remove the staging copy. For rotation, issue
and test a new ID and key before revoking the old one. Registration retries
with identical active metadata, repeat revocations, and unchanged quotas
are no-ops. Revoked IDs are not reactivated by this command. Operators
cannot read or delete the audit table with these grants. A separate audit
reader can inspect the database login, operation, tenant, target, change
reference and quota change. Changes and their audit insertion commit
together when made through the command; this is not a substitute for
database-level auditing of direct statements by privileged logins.
Never put credentials or sensitive free text in identifiers or reference
fields.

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
probe timeout, missing required write-column grants, or exhausted worker
capacity. The probe checks the runtime's actual read projections and
write-column privileges without reading or changing tenant rows. It does
not verify that data, constraints, credentials, or domain engines are
correct; exercise an authenticated read and write before promotion. Use
multiple consecutive readiness failures before removing a replica to avoid
flapping on a brief capacity spike.
On Unix, SIGTERM (including container stop) stops accepting new requests
and lets in-flight requests finish; set an appropriate shutdown grace
period. Verify secret rotation and ingress in each real deployment.

### Staged bearer key rotation

Use an approved secret manager and test against a designated synthetic
tenant before changing token issuance. Publish the replacement and the
retiring verifier together, with an explicit retirement deadline sized
for your token lifetime, projection delay, and clock skew. Keep issuers
on the old key until authenticated probes against **each replica** accept
the new key; a load-balanced probe alone cannot confirm convergence.
Switch issuers, monitor authentication failures, and remove the retiring
verifier only after the overlap. Probe every replica again before calling
the rotation complete. Never restore a retired key if compromise is
suspected.

If a projection is withdrawn, bearer verification on the affected
replica fails closed rather than reusing an old keyring. Process
liveness and API-key authentication can still be healthy. Monitor a
synthetic bearer-authenticated request separately and restore only an
approved projection; no process restart should be needed. The packaged
CI rehearsal uses independently mounted disposable projections; it does
not certify a live secret-manager deployment.

### Optional operator console

Set `TERA_RRJ_ENABLE_CONSOLE=1` to serve `/console` on the runtime
origin. Leave it unset or set it to `0` to disable the console. Use
HTTPS (or loopback for local verification). The page uses a tenant API
key and the same authorization and quota checks as direct API calls.
The console itself does not store the key, send browser cookies, or
run OCR. Use **Clear session** before leaving the console open on a
shared workstation. This operator surface is not the public SaaS app.
