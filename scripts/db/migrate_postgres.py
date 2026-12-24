"""Apply the checked-in foundation migrations to a dedicated PostgreSQL schema."""

from dataclasses import dataclass
from hashlib import sha256
import os
from pathlib import Path
import re
import sys

import psycopg
from psycopg import sql


ROOT = Path(__file__).resolve().parents[2]
SCHEMA = "tera_rrj"
COMPONENTS = ("auth", "kernel")
FILENAME = re.compile(r"(\d{4})_[a-z0-9_]+\.sql\Z")
LEDGER = "schema_migrations"


class MigrationError(Exception):
    pass


@dataclass(frozen=True)
class Migration:
    component: str
    name: str
    checksum: str
    statement: str


def discover(root: Path) -> list[Migration]:
    migrations = []
    for component in COMPONENTS:
        folder = root / "core" / component / "migrations"
        files = sorted(folder.glob("*.sql"))
        if not files:
            raise MigrationError(f"No checked-in SQL migrations for {component}")
        for version, path in enumerate(files, 1):
            match = FILENAME.fullmatch(path.name)
            if match is None or int(match[1]) != version:
                raise MigrationError(f"Invalid migration sequence: {component}/{path.name}")
            data = path.read_bytes()
            migrations.append(Migration(component, path.name, sha256(data).hexdigest(), data.decode("utf-8")))
    return migrations


def apply_migrations(connection, root: Path = ROOT, *, schema: str = SCHEMA) -> list[str]:
    """Apply all pending migrations atomically using a fresh autocommit connection."""
    if not connection.autocommit:
        raise MigrationError("Open the migration connection with autocommit=True")
    migrations = discover(root)
    identifier = sql.Identifier(schema)
    ledger = sql.Identifier(schema, LEDGER)
    applied_now = []
    with connection.transaction(), connection.cursor() as cursor:
        cursor.execute("SELECT pg_catalog.pg_advisory_xact_lock(721835, pg_catalog.hashtext(%s))", (schema,))
        cursor.execute(sql.SQL("CREATE SCHEMA IF NOT EXISTS {}").format(identifier))
        cursor.execute(
            """SELECT relname FROM pg_catalog.pg_class
               JOIN pg_catalog.pg_namespace ON relnamespace = pg_namespace.oid
               WHERE nspname = %s AND relkind IN ('r', 'p', 'v', 'm', 'f', 'S')""",
            (schema,),
        )
        relations = {row[0] for row in cursor.fetchall()}
        if relations and LEDGER not in relations:
            raise MigrationError("Refusing to adopt a non-empty schema without migration history")
        cursor.execute(
            sql.SQL("""CREATE TABLE IF NOT EXISTS {} (
                component TEXT NOT NULL,
                filename TEXT NOT NULL,
                checksum TEXT NOT NULL,
                applied_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
                PRIMARY KEY (component, filename)
            )""").format(ledger)
        )
        cursor.execute(sql.SQL("SELECT component, filename, checksum FROM {}").format(ledger))
        history = {(component, name): checksum for component, name, checksum in cursor.fetchall()}
        expected = {(item.component, item.name): item.checksum for item in migrations}
        unknown = history.keys() - expected.keys()
        if unknown:
            raise MigrationError(f"Applied migration absent from checkout: {'/'.join(sorted(unknown)[0])}")
        seen_missing = set()
        for item in migrations:
            key = (item.component, item.name)
            if key not in history:
                seen_missing.add(item.component)
            elif history[key] != item.checksum:
                raise MigrationError(f"Applied migration checksum changed: {'/'.join(key)}")
            elif item.component in seen_missing:
                raise MigrationError(f"Migration history has a gap before {'/'.join(key)}")
        cursor.execute(sql.SQL("SET LOCAL search_path TO {}, pg_catalog").format(identifier))
        for item in migrations:
            key = (item.component, item.name)
            if key in history:
                continue
            try:
                cursor.execute(sql.SQL(item.statement), prepare=False)
            except psycopg.Error as error:
                raise MigrationError(f"Migration failed: {'/'.join(key)} (SQLSTATE {error.sqlstate})") from error
            cursor.execute(
                sql.SQL("INSERT INTO {} (component, filename, checksum) VALUES (%s, %s, %s)").format(ledger),
                (*key, item.checksum),
            )
            applied_now.append("/".join(key))
    return applied_now


def main() -> int:
    dsn = os.environ.get("TERA_RRJ_DATABASE_URL")
    if not dsn:
        print("Set TERA_RRJ_DATABASE_URL before applying migrations.", file=sys.stderr)
        return 2
    try:
        with psycopg.connect(dsn, autocommit=True, connect_timeout=10) as connection:
            applied = apply_migrations(connection)
    except (MigrationError, OSError, UnicodeError) as error:
        print(error, file=sys.stderr)
        return 1
    except psycopg.Error as error:
        print(f"PostgreSQL migration connection or transaction failed (SQLSTATE {error.sqlstate}).", file=sys.stderr)
        return 1
    for item in applied:
        print(f"Applied {item}")
    print(f"{len(applied)} PostgreSQL migration(s) applied.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
