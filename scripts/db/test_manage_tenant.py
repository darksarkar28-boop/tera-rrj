"""Exercise tenant operations on a disposable PostgreSQL database."""

from concurrent.futures import ThreadPoolExecutor, TimeoutError
import os
from pathlib import Path
import tempfile
import unittest
from uuid import uuid4

import psycopg
from psycopg import sql

from manage_tenant import OperatorError, connect_verified, generate_key, manage, parser, protected_key_hash
from migrate_postgres import apply_migrations


class TenantOperatorTests(unittest.TestCase):
    def setUp(self):
        self.dsn = os.environ["TERA_RRJ_TEST_DATABASE_URL"]
        self.schema = "rrj_op_" + uuid4().hex
        self.files = tempfile.TemporaryDirectory()
        self.addCleanup(self.files.cleanup)
        self.file = Path(self.files.name) / "key"
        generate_key(self.file)
        self.admin = self.connect()
        self.addCleanup(self.admin.close)
        self.addCleanup(self.admin.execute, sql.SQL("DROP SCHEMA IF EXISTS {} CASCADE").format(
            sql.Identifier(self.schema)))
        apply_migrations(self.admin, schema=self.schema)

    def connect(self):
        return psycopg.connect(self.dsn, autocommit=True, connect_timeout=5)

    def execute(self, operation, *values, connection=None, tenant="tenant-a"):
        args = parser().parse_args([operation, "--tenant", tenant, "--reference", "OPS-1", *values])
        return manage(connection or self.admin, args, schema=self.schema)

    def register(self, *, ident="key-a", role="viewer", **kwargs):
        return self.execute("register-key", "--key-id", ident, "--actor", "service-a",
                            "--role", role, "--key-file", str(self.file), **kwargs)

    def table(self, name):
        return sql.Identifier(self.schema, f"tera_rrj_{name}")

    def test_key_file_is_private_and_never_overwritten(self):
        self.assertEqual(self.file.stat().st_mode & 0o777, 0o600)
        digest = protected_key_hash(self.file)
        with self.assertRaises(FileExistsError):
            generate_key(self.file)
        self.assertEqual(protected_key_hash(self.file), digest)
        symlink = self.file.with_name("linked")
        symlink.symlink_to(self.file)
        with self.assertRaises(OSError):
            protected_key_hash(symlink)
        self.file.chmod(0o644)
        with self.assertRaisesRegex(OperatorError, "private"):
            self.register()

    def test_key_retry_conflicts_scoped_revoke_and_no_resurrection(self):
        self.assertTrue(self.register())
        self.assertFalse(self.register())
        with self.assertRaisesRegex(OperatorError, "already exists or is revoked"):
            self.register(ident="another-key", tenant="tenant-b")
        with self.assertRaisesRegex(OperatorError, "already exists or is revoked"):
            self.register(role="operator")
        with self.assertRaisesRegex(OperatorError, "No credential"):
            self.execute("revoke-key", "--key-id", "key-a", tenant="tenant-b")
        self.assertTrue(self.execute("revoke-key", "--key-id", "key-a"))
        self.assertFalse(self.execute("revoke-key", "--key-id", "key-a"))
        with self.assertRaisesRegex(OperatorError, "already exists or is revoked"):
            self.register()
        row = self.admin.execute(sql.SQL("SELECT key_hash_sha256, revoked_at_ms FROM {}").format(
            self.table("auth_api_keys"))).fetchone()
        self.assertEqual(row[0], protected_key_hash(self.file))
        self.assertIsNotNone(row[1])
        rows = self.admin.execute(sql.SQL("""SELECT operation, tenant_id, target_id, change_ref, operator_login
            FROM {} ORDER BY occurred_at""").format(self.table("operator_audit"))).fetchall()
        login = self.admin.execute("SELECT session_user").fetchone()[0]
        self.assertEqual(rows, [(op, "tenant-a", "key-a", "OPS-1", login)
                                for op in ("register-key", "revoke-key")])

    def test_policy_mutation_rolls_back_if_audit_insert_fails(self):
        self.admin.execute(sql.SQL("ALTER TABLE {} ADD CHECK (change_ref <> 'OPS-1')").format(
            self.table("operator_audit")))
        with self.assertRaises(psycopg.errors.CheckViolation):
            self.register()
        with self.assertRaises(psycopg.errors.CheckViolation):
            self.execute("set-quota", "--units", "1")
        for table in ("auth_api_keys", "usage_quotas", "operator_audit"):
            self.assertEqual(self.admin.execute(sql.SQL("SELECT count(*) FROM {}").format(
                self.table(table))).fetchone()[0], 0)

    def test_quota_serializes_with_admission_and_audits_old_new_limits(self):
        self.assertTrue(self.execute("set-quota", "--units", "5"))
        self.assertFalse(self.execute("set-quota", "--units", "5"))
        with self.assertRaises(OperatorError):
            self.execute("set-quota", "--units", "-1")

        def change():
            with self.connect() as connection:
                return self.execute("set-quota", "--units", "0", connection=connection)

        with ThreadPoolExecutor(max_workers=1) as pool:
            with self.admin.transaction():
                self.admin.execute("SELECT pg_catalog.pg_advisory_xact_lock(721836, pg_catalog.hashtext('tenant-a'))")
                future = pool.submit(change)
                with self.assertRaises(TimeoutError):
                    future.result(timeout=0.2)
            self.assertTrue(future.result(timeout=5))
        rows = self.admin.execute(sql.SQL("SELECT previous_limit, new_limit FROM {} ORDER BY occurred_at").format(
            self.table("operator_audit"))).fetchall()
        self.assertEqual(rows, [(None, 5), (5, 0)])

    def test_operator_transport_requires_explicit_tls_host(self):
        with self.assertRaisesRegex(OperatorError, "single TLS hostname"):
            connect_verified("dbname=postgres")
        with self.assertRaisesRegex(OperatorError, "single TLS hostname"):
            connect_verified("host=localhost,localhost dbname=postgres")


if __name__ == "__main__":
    unittest.main()
