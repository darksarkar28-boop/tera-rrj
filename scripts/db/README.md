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
