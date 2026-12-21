"""Provision tenant bearer credentials and quota policy over verified PostgreSQL TLS."""

import argparse
import hashlib
import json
import os
import re
import secrets
import stat
import sys
import time

import psycopg
from psycopg import sql
from psycopg.conninfo import conninfo_to_dict

try:
    from .migrate_postgres import SCHEMA
except ImportError:  # Direct CLI execution
    from migrate_postgres import SCHEMA


ROLES = ("viewer", "operator", "admin")
IDENT = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.:-]{0,127}")
TOKEN = re.compile(rb"[A-Za-z0-9_-]{43}")


class OperatorError(Exception):
    pass


def protected_key_hash(path):
    # Reject symlinks and special files; nonblocking prevents a FIFO from hanging the CLI.
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as key:
        mode = os.fstat(key.fileno())
        if not stat.S_ISREG(mode.st_mode) or mode.st_mode & 0o077 or mode.st_uid != os.geteuid():
            raise OperatorError("Key file must be private, regular, and owned by the current user")
        token = key.read(45).removesuffix(b"\n")
        if not TOKEN.fullmatch(token):
            raise OperatorError("Expected a 43-character base64url key; use generate-key")
        return hashlib.sha256(token).hexdigest()


def generate_key(path):
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
    with os.fdopen(os.open(path, flags, 0o600), "w", encoding="ascii") as key:
        key.write(secrets.token_urlsafe(32) + "\n")


def connect_verified(dsn):
    if not re.fullmatch(r"[A-Za-z0-9.:-]+", conninfo_to_dict(dsn).get("host", "")):
        raise OperatorError("Database URL must explicitly name a single TLS hostname or IP address")
    connection = psycopg.connect(dsn, autocommit=True, connect_timeout=10,
                                 sslmode="verify-full", gssencmode="disable")
    if not connection.pgconn.ssl_in_use:
        connection.close()
        raise OperatorError("Verified database TLS is required")
    return connection


def manage(connection, args, *, schema=SCHEMA):
    if not connection.autocommit:
        raise OperatorError("Open a fresh autocommit connection before making a change")
    for value in (args.tenant, args.reference, getattr(args, "key_id", args.tenant),
                  getattr(args, "actor", args.tenant)):
        if not IDENT.fullmatch(value):
            raise OperatorError("Invalid tenant, key, actor, or change-reference identifier")
    key_table = sql.Identifier(schema, "tera_rrj_auth_api_keys")
    quota_table = sql.Identifier(schema, "tera_rrj_usage_quotas")
    audit_table = sql.Identifier(schema, "tera_rrj_operator_audit")
    previous = limit = None
    target = getattr(args, "key_id", args.tenant)
    now = time.time_ns() // 1_000_000
    with connection.transaction(), connection.cursor() as cur:
        cur.execute("SET LOCAL lock_timeout = '5s'")
        cur.execute("SET LOCAL statement_timeout = '15s'")
        if args.operation == "register-key":
            if not args.role or any(role not in ROLES for role in args.role):
                raise OperatorError("An allowed role must be supplied")
            digest = protected_key_hash(args.key_file)
            roles = sorted(set(args.role))
            cur.execute(sql.SQL("""INSERT INTO {}
                (id, tenant_id, actor_id, key_hash_sha256, roles_json, created_at_ms, updated_at_ms)
                VALUES (%s, %s, %s, %s, %s, %s, %s) ON CONFLICT DO NOTHING RETURNING id""").format(key_table),
                        (target, args.tenant, args.actor, digest, json.dumps(roles), now, now))
            if cur.fetchone() is None:
                cur.execute(sql.SQL("""SELECT actor_id, key_hash_sha256, roles_json, revoked_at_ms FROM {}
                    WHERE id = %s AND tenant_id = %s""").format(key_table), (target, args.tenant))
                found = cur.fetchone()
                if (found and found[0] == args.actor and found[1] == digest and found[3] is None
                        and json.loads(found[2]) == roles):
                    return False
                raise OperatorError("A credential with that ID or key already exists or is revoked")
        elif args.operation == "revoke-key":
            cur.execute(sql.SQL("""UPDATE {} SET revoked_at_ms = %s, updated_at_ms = %s
                WHERE id = %s AND tenant_id = %s AND revoked_at_ms IS NULL RETURNING id""").format(key_table),
                        (now, now, target, args.tenant))
            if cur.fetchone() is None:
                cur.execute(sql.SQL("SELECT 1 FROM {} WHERE id = %s AND tenant_id = %s").format(key_table),
                            (target, args.tenant))
                if cur.fetchone() is not None:
                    return False
                raise OperatorError("No credential with that ID in this tenant")
        elif args.operation == "set-quota":
            limit = args.units
            if not 0 <= limit <= 2**63 - 1:
                raise OperatorError("Quota must fit a nonnegative PostgreSQL BIGINT")
            # Same tenant lock as Rust admission, so policy can't race past an in-flight charge.
            cur.execute("SELECT pg_catalog.pg_advisory_xact_lock(721836, pg_catalog.hashtext(%s))",
                        (args.tenant,))
            cur.execute(sql.SQL("SELECT max_units FROM {} WHERE tenant_id = %s").format(quota_table),
                        (args.tenant,))
            row = cur.fetchone()
            previous = row[0] if row else None
            if previous == limit:
                return False
            cur.execute(sql.SQL("""INSERT INTO {} (tenant_id, max_units) VALUES (%s, %s)
                ON CONFLICT (tenant_id) DO UPDATE SET max_units = EXCLUDED.max_units""").format(quota_table),
                        (args.tenant, limit))
        else:
            raise OperatorError("Unknown operation")
        cur.execute(sql.SQL("""INSERT INTO {}
            (operation, tenant_id, target_id, change_ref, previous_limit, new_limit)
            VALUES (%s, %s, %s, %s, %s, %s)""").format(audit_table),
                    (args.operation, args.tenant, target, args.reference, previous, limit))
    return True


def parser():
    top = argparse.ArgumentParser(description=__doc__)
    commands = top.add_subparsers(dest="operation", required=True)
    commands.add_parser("generate-key").add_argument("--key-file", required=True)
    for operation in ("register-key", "revoke-key", "set-quota"):
        command = commands.add_parser(operation)
        command.add_argument("--tenant", required=True)
        command.add_argument("--reference", required=True, help="Non-secret change ticket ID")
        if operation == "set-quota":
            command.add_argument("--units", required=True, type=int)
        else:
            command.add_argument("--key-id", required=True)
        if operation == "register-key":
            command.add_argument("--actor", required=True)
            command.add_argument("--role", choices=ROLES, required=True, action="append")
            command.add_argument("--key-file", required=True)
    return top


def main():
    args = parser().parse_args()
    try:
        if args.operation == "generate-key":
            generate_key(args.key_file)
            print("Credential created in the protected output file.")
        else:
            dsn = os.environ.get("TERA_RRJ_OPERATOR_DATABASE_URL")
            if not dsn:
                raise OperatorError("Set TERA_RRJ_OPERATOR_DATABASE_URL to the dedicated operator connection")
            with connect_verified(dsn) as connection:
                changed = manage(connection, args)
            print("Change committed." if changed else "No change needed.")
    except OperatorError as error:
        print(error, file=sys.stderr)
        return 1
    except psycopg.Error as error:
        print(f"Operator database command failed (SQLSTATE {error.sqlstate or 'unavailable'}). "
              "Check connectivity or permissions; safely retry the same command if the outcome is unknown.",
              file=sys.stderr)
        return 1
    except (OSError, ValueError):
        print("Unable to use the protected key file or stored credential metadata.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
