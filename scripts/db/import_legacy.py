"""Offline, one-shot migration from tera-rrj file stores to PostgreSQL."""

import argparse
import json
import os
from pathlib import Path
import re
import sys

from blake3 import blake3
import psycopg
from psycopg import sql
from psycopg.conninfo import conninfo_to_dict

from migrate_postgres import SCHEMA, discover, ROOT

API = ("id", "tenant_id", "actor_id", "key_hash_sha256", "roles",
       "revoked_at_ms", "created_at_ms", "updated_at_ms")
SESSION = ("id", "tenant_id", "actor_id", "session_hash_sha256", "roles",
           "expires_at_ms", "revoked_at_ms", "created_at_ms")
STATE = ("id", "tenant_id", "idempotency_key", "request_fingerprint", "status",
         "payload_json", "audit_checksum", "version", "deleted_at_ms",
         "created_at_ms", "updated_at_ms")
USAGE = ("entry_id", "tenant_id", "feature_id", "job_id", "units_consumed",
         "recorded_at_ms", "entry_checksum")
MAX_BIGINT = (1 << 63) - 1
FEATURE = re.compile(r"R34-F(?:0[1-9]|[1-7][0-9]|80)\Z")
HASH = re.compile(r"[0-9a-f]{64}\Z")
TABLES = {
    "tera_rrj_auth_api_keys": tuple("roles_json" if f == "roles" else f for f in API),
    "tera_rrj_auth_sessions": tuple("roles_json" if f == "roles" else f for f in SESSION),
    "tera_rrj_feature_state": ("feature_id", *STATE),
    "tera_rrj_usage_ledger": USAGE,
    "tera_rrj_usage_quotas": ("tenant_id", "max_units"),
}


class ImportError(Exception):
    pass


class DryRunRollback(Exception):
    pass


def require(condition, message):
    if not condition:
        raise ImportError(message)


def nonempty(value):
    return isinstance(value, str) and bool(value) and "\0" not in value


def bigint(value):
    return type(value) is int and 0 <= value <= MAX_BIGINT


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "Input JSON contains duplicate fields")
        result[key] = value
    return result


def nonfinite(_):
    raise ImportError("Input JSON contains a non-finite number")


def decode(value):
    return json.loads(value, object_pairs_hook=unique_object, parse_constant=nonfinite)


def load_json(path):
    with path.open(encoding="utf-8") as source:
        return json.load(source, object_pairs_hook=unique_object, parse_constant=nonfinite)


def wal_lines(path):
    with path.open(encoding="utf-8") as source:
        for line in source:
            if line.strip():
                require(line.endswith("\n"), "WAL has an incomplete final frame")
                yield decode(line)


def rust_json(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def checked_record(row, fields):
    require(isinstance(row, dict) and set(row) == set(fields), "Unexpected record fields")
    for field, value in row.items():
        if field == "roles":
            valid = isinstance(value, list) and all(nonempty(role) for role in value)
        elif field in ("revoked_at_ms", "deleted_at_ms"):
            valid = value is None or bigint(value)
        elif field.endswith("_at_ms") or field in ("version", "units_consumed"):
            valid = bigint(value)
        else:
            valid = nonempty(value)
        require(valid, "Invalid record field: " + field)
    return tuple(row[field] for field in fields)


def auth_rows(snapshot, label, fields, hash_name):
    store = snapshot[label]
    require(isinstance(store, dict), "Invalid credential store")
    rows = []
    for key, record in store.items():
        checked_record(record, fields)
        require(key == record[hash_name] and HASH.fullmatch(key),
                "Credential hash is invalid or mismatched")
        rows.append(tuple(rust_json(record[f]) if f == "roles" else record[f] for f in fields))
    return rows


def state_rows(feature, path):
    latest = {}
    bindings = {}
    for frame in wal_lines(path):
        require(isinstance(frame, dict) and set(frame) == {"record", "frame_checksum"},
                "Unexpected state WAL frame")
        record = frame["record"]
        row = checked_record(record, STATE)
        encoded = rust_json(dict(zip(STATE, row))).encode()
        require(blake3(encoded).hexdigest() == frame["frame_checksum"],
                "State WAL checksum mismatch")
        decode(record["payload_json"])
        key = (record["tenant_id"], record["idempotency_key"])
        ident = record["id"]
        require(record["version"] > 0 and
                record["created_at_ms"] <= record["updated_at_ms"] and
                (record["deleted_at_ms"] is not None) == (record["status"] == "deleted"),
                "Invalid state lifecycle metadata")
        require(bindings.setdefault(key, ident) == ident, "Conflicting state idempotency binding")
        if previous := latest.get(ident):
            fixed = ("tenant_id", "idempotency_key", "request_fingerprint", "created_at_ms")
            require(previous["deleted_at_ms"] is None and
                    record["version"] == previous["version"] + 1 and
                    all(record[f] == previous[f] for f in fixed),
                    "Invalid state WAL transition")
        latest[ident] = record
    return [(feature, *(record[f] for f in STATE)) for record in latest.values()]


def collect_inputs(auth, states, usage, quotas):
    data = {table: [] for table in TABLES}
    if auth is not None:
        snapshot = load_json(auth)
        require(isinstance(snapshot, dict) and set(snapshot) == {"api_keys", "sessions"},
                "Unexpected credential snapshot format")
        data["tera_rrj_auth_api_keys"] = auth_rows(snapshot, "api_keys", API, "key_hash_sha256")
        data["tera_rrj_auth_sessions"] = auth_rows(snapshot, "sessions", SESSION, "session_hash_sha256")
    seen_features = set()
    for feature, path in states:
        require(FEATURE.fullmatch(feature) and feature not in seen_features,
                "Invalid or duplicate state feature ID")
        seen_features.add(feature)
        data["tera_rrj_feature_state"].extend(state_rows(feature, path))
    ceilings = load_json(quotas) if quotas is not None else {}
    require(isinstance(ceilings, dict) and
            all(nonempty(t) and bigint(limit) for t, limit in ceilings.items()),
            "Quota file must map tenant IDs to nonnegative BIGINT ceilings")
    data["tera_rrj_usage_quotas"] = list(ceilings.items())
    totals = {}
    if usage is not None:
        for record in wal_lines(usage):
            row = checked_record(record, USAGE)
            require(FEATURE.fullmatch(record["feature_id"]), "Invalid usage feature ID")
            checksum = blake3(":".join(str(v) for v in row[:-1]).encode()).hexdigest()
            require(checksum == row[-1], "Usage WAL checksum mismatch")
            tenant = record["tenant_id"]
            total = totals.get(tenant, 0) + record["units_consumed"]
            require(tenant in ceilings and total <= ceilings[tenant],
                    "Missing quota or legacy total exceeds quota")
            totals[tenant] = total
            data["tera_rrj_usage_ledger"].append(row)
    require(any(data.values()), "No legacy rows to import")
    return data


def import_rows(connection, data, *, apply=False, schema=SCHEMA):
    """Lock and populate an empty migrated destination, or validate with rollback."""
    require(connection.autocommit, "Import requires a fresh autocommit connection")
    try:
        with connection.transaction(), connection.cursor() as cursor:
            cursor.execute("SET LOCAL lock_timeout = '5s'")
            cursor.execute("SET LOCAL statement_timeout = '60s'")
            cursor.execute("SELECT pg_catalog.pg_advisory_xact_lock(721835, pg_catalog.hashtext(%s))",
                           (schema,))
            cursor.execute(sql.SQL("SELECT component, filename, checksum FROM {}").format(
                sql.Identifier(schema, "schema_migrations")))
            expected = {(item.component, item.name, item.checksum) for item in discover(ROOT)}
            require(set(cursor.fetchall()) == expected, "Destination schema migrations do not match checkout")
            tables = [sql.Identifier(schema, name) for name in TABLES]
            cursor.execute(sql.SQL("LOCK TABLE {} IN ACCESS EXCLUSIVE MODE").format(
                sql.SQL(", ").join(tables)))
            for name, table in zip(TABLES, tables):
                cursor.execute(sql.SQL("SELECT 1 FROM {} LIMIT 1").format(table))
                require(cursor.fetchone() is None, "Destination already contains data; import refused")
                fields = TABLES[name]
                if not data[name]:
                    continue
                cursor.executemany(sql.SQL("INSERT INTO {} ({}) VALUES ({})").format(
                    table, sql.SQL(", ").join(map(sql.Identifier, fields)),
                    sql.SQL(", ").join(sql.Placeholder() for _ in fields)), data[name])
            if not apply:
                raise DryRunRollback()
    except DryRunRollback:
        pass


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--auth", type=Path, help="Legacy credential JSON snapshot")
    parser.add_argument("--state", nargs=2, action="append", default=[], metavar=("FEATURE", "WAL"))
    parser.add_argument("--usage", type=Path, help="Legacy usage JSONL WAL")
    parser.add_argument("--quotas", type=Path, help="JSON mapping tenant IDs to quota ceilings")
    parser.add_argument("--apply", action="store_true", help="Commit writes (default: roll back)")
    args = parser.parse_args(argv)
    dsn = os.environ.get("TERA_RRJ_DATABASE_URL")
    if not dsn:
        parser.error("Set TERA_RRJ_DATABASE_URL for the destination")
    try:
        data = collect_inputs(args.auth, [(f, Path(p)) for f, p in args.state],
                              args.usage, args.quotas)
        hostname = conninfo_to_dict(dsn).get("host", "")
        require(re.fullmatch(r"[A-Za-z0-9.:-]+", hostname),
                "Database URL must explicitly name a single TLS hostname or IP address")
        with psycopg.connect(dsn, autocommit=True, connect_timeout=10,
                             sslmode="verify-full", gssencmode="disable") as connection:
            require(connection.pgconn.ssl_in_use, "Verified TLS is required")
            import_rows(connection, data, apply=args.apply)
    except ImportError as error:
        print(f"Import refused: {error}.", file=sys.stderr)
        return 1
    except (OSError, ValueError, RecursionError):
        print("Import refused: could not read or parse the supplied inputs.", file=sys.stderr)
        return 1
    except psycopg.Error as error:
        print(f"PostgreSQL import failed (SQLSTATE {error.sqlstate or 'unavailable'}). "
              "If the connection was lost, verify the destination before retrying.", file=sys.stderr)
        return 1
    print("Imported:" if args.apply else "Validated and rolled back:")
    for table, rows in data.items():
        print(f"  {table}: {len(rows)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
