"""Integration coverage against a disposable real PostgreSQL database."""

from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import shutil
import tempfile
import unittest
from uuid import uuid4

import psycopg
from psycopg import sql

from migrate_postgres import MigrationError, ROOT, apply_migrations, discover


class MigrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dsn = os.environ["TERA_RRJ_TEST_DATABASE_URL"]

    def setUp(self):
        self.schema = f"rrj_test_{uuid4().hex}"

    def tearDown(self):
        with self.connect() as connection:
            connection.execute(sql.SQL("DROP SCHEMA IF EXISTS {} CASCADE").format(sql.Identifier(self.schema)))

    def connect(self):
        return psycopg.connect(self.dsn, autocommit=True, connect_timeout=10)

    def apply(self, root=ROOT):
        with self.connect() as connection:
            return apply_migrations(connection, root, schema=self.schema)

    def copy_migrations(self, target):
        for component in ("auth", "kernel"):
            subfolder = Path("core", component, "migrations")
            shutil.copytree(ROOT / subfolder, target / subfolder)

    def test_simultaneous_runs_apply_each_migration_once_and_create_real_tables(self):
        with ThreadPoolExecutor(max_workers=2) as threads:
            first = threads.submit(self.apply)
            second = threads.submit(self.apply)
            self.assertEqual(sorted((len(first.result()), len(second.result()))), [0, len(discover(ROOT))])
        self.assertEqual(self.apply(), [])
        with self.connect() as connection:
            for table in ("tera_rrj_auth_api_keys", "tera_rrj_auth_sessions", "tera_rrj_usage_ledger", "tera_rrj_core_f01_state_f01"):
                row = connection.execute("SELECT pg_catalog.to_regclass(%s)", (f"{self.schema}.{table}",)).fetchone()
                self.assertIsNotNone(row[0], table)

    def test_rejects_modified_applied_migration(self):
        self.apply()
        with tempfile.TemporaryDirectory() as temporary:
            target = Path(temporary)
            self.copy_migrations(target)
            path = sorted((target / "core/auth/migrations").glob("*.sql"))[0]
            with path.open("a", encoding="utf-8") as out:
                out.write("\n-- drifted after deployment\n")
            with self.assertRaisesRegex(MigrationError, "checksum changed"):
                self.apply(target)

    def test_failing_migration_rolls_back_schema_and_history(self):
        with tempfile.TemporaryDirectory() as temporary:
            target = Path(temporary)
            self.copy_migrations(target)
            kernel = target / "core/kernel/migrations"
            next_index = 1 + len(list(kernel.glob("*.sql")))
            (kernel / f"{next_index:04d}_failure.sql").write_text(
                "SELECT * FROM nonexistent_migration_test_relation;", encoding="utf-8"
            )
            with self.assertRaisesRegex(MigrationError, "SQLSTATE 42P01"):
                self.apply(target)
        with self.connect() as connection:
            row = connection.execute("SELECT pg_catalog.to_regnamespace(%s)", (self.schema,)).fetchone()
            self.assertIsNone(row[0])
        self.assertEqual(len(self.apply()), len(discover(ROOT)))

    def test_rejects_existing_schema_without_migration_history(self):
        with self.connect() as connection:
            connection.execute(sql.SQL("CREATE SCHEMA {}").format(sql.Identifier(self.schema)))
            connection.execute(sql.SQL("CREATE TABLE {} (id INTEGER)").format(sql.Identifier(self.schema, "existing")))
        with self.assertRaisesRegex(MigrationError, "non-empty schema"):
            self.apply()


if __name__ == "__main__":
    unittest.main()
