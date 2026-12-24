"""Exercise the offline importer with generated fixtures and disposable PostgreSQL."""

import json
import os
from pathlib import Path
import tempfile
import unittest
from uuid import uuid4

from blake3 import blake3
import psycopg
from psycopg import sql

from import_legacy import ImportError, TABLES, collect_inputs, import_rows
from migrate_postgres import apply_migrations


class LegacyImportTests(unittest.TestCase):
    def setUp(self):
        self.folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.auth = self.folder / "auth.json"
        self.state = self.folder / "entity.wal"
        self.usage = self.folder / "usage.wal"
        self.quota = self.folder / "quota.json"
        self.schema = f"rrj_import_{uuid4().hex}"
        key_hash = "a" * 64
        session_hash = "b" * 64
        self.auth.write_text(json.dumps({
            "api_keys": {key_hash: dict(id="key", tenant_id="a", actor_id="owner",
                                       key_hash_sha256=key_hash, roles=["admin"], created_at_ms=1,
                                       updated_at_ms=20, revoked_at_ms=20)},
            "sessions": {session_hash: dict(id="session", tenant_id="b", actor_id="viewer",
                                            session_hash_sha256=session_hash, roles=["viewer"],
                                            created_at_ms=1, expires_at_ms=2, revoked_at_ms=None)},
        }), encoding="utf-8")
        record = dict(id="entity", tenant_id="a", idempotency_key="same", request_fingerprint="fp",
                      status="active", payload_json='{"note":"é 🚀"}', audit_checksum="audit",
                      version=1, deleted_at_ms=None, created_at_ms=1, updated_at_ms=1)
        tombstone = dict(record, status="deleted", version=2, deleted_at_ms=5, updated_at_ms=5)
        with self.state.open("w", encoding="utf-8") as out:
            for value in (record, tombstone):
                payload = json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode()
                print(json.dumps(dict(record=value, frame_checksum=blake3(payload).hexdigest())), file=out)
        entry = dict(entry_id="usg-1", tenant_id="a", feature_id="R34-F01", job_id="job",
                     units_consumed=3, recorded_at_ms=5,
                     entry_checksum=blake3(b"usg-1:a:R34-F01:job:3:5").hexdigest())
        self.usage.write_text(json.dumps(entry) + "\n", encoding="utf-8")
        self.quota.write_text('{"a":10,"b":10}', encoding="utf-8")

    def connect(self):
        return psycopg.connect(os.environ["TERA_RRJ_TEST_DATABASE_URL"], autocommit=True)

    def prepare(self):
        with self.connect() as connection:
            apply_migrations(connection, schema=self.schema)
        self.addCleanup(self.drop_schema)

    def drop_schema(self):
        with self.connect() as connection:
            connection.execute(sql.SQL("DROP SCHEMA {} CASCADE").format(sql.Identifier(self.schema)))

    def collect(self):
        return collect_inputs(self.auth, [("R34-F01", self.state)], self.usage, self.quota)

    def rows(self, table, columns):
        with self.connect() as connection:
            return connection.execute(
                sql.SQL("SELECT {} FROM {}").format(
                    sql.SQL(", ").join(map(sql.Identifier, columns)),
                    sql.Identifier(self.schema, table)),
            ).fetchall()

    def test_dry_run_and_commit_preserve_auth_tombstones_and_charges(self):
        self.prepare()
        data = self.collect()
        with self.connect() as connection:
            import_rows(connection, data, schema=self.schema)
        for table in TABLES:
            self.assertEqual(self.rows(table, TABLES[table]), [])
        with self.connect() as connection:
            import_rows(connection, data, apply=True, schema=self.schema)
            with self.assertRaisesRegex(ImportError, "already contains data"):
                import_rows(connection, data, apply=True, schema=self.schema)
        self.assertEqual(self.rows("tera_rrj_auth_api_keys", ("revoked_at_ms",)), [(20,)])
        self.assertEqual(self.rows("tera_rrj_auth_sessions", ("expires_at_ms",)), [(2,)])
        self.assertEqual(self.rows("tera_rrj_feature_state", ("version", "deleted_at_ms")), [(2, 5)])
        self.assertEqual(self.rows("tera_rrj_usage_ledger", ("job_id", "units_consumed")), [("job", 3)])
        self.assertEqual(sorted(self.rows("tera_rrj_usage_quotas", ("tenant_id", "max_units"))),
                         [("a", 10), ("b", 10)])

    def test_unique_conflict_rolls_back_earlier_tables(self):
        self.prepare()
        with self.usage.open("a", encoding="utf-8") as out:
            out.write(self.usage.read_text(encoding="utf-8"))
        with self.connect() as connection:
            with self.assertRaises(psycopg.errors.UniqueViolation):
                import_rows(connection, self.collect(), apply=True, schema=self.schema)
        for table in TABLES:
            self.assertEqual(self.rows(table, TABLES[table]), [])

    def test_incomplete_or_corrupted_wal_refused(self):
        original = self.state.read_text(encoding="utf-8")
        self.state.write_text(original.rstrip("\n"), encoding="utf-8")
        with self.assertRaisesRegex(ImportError, "incomplete"):
            self.collect()
        self.state.write_text(original.replace('"active"', '"other"'), encoding="utf-8")
        with self.assertRaisesRegex(ImportError, "checksum"):
            self.collect()

    def test_corrupted_usage_or_unknown_quota_refused(self):
        self.quota.write_text('{"b":10}', encoding="utf-8")
        with self.assertRaisesRegex(ImportError, "Missing quota"):
            self.collect()
        original = self.usage.read_text(encoding="utf-8")
        self.usage.write_text(original.replace('"job"', '"changed"'), encoding="utf-8")
        with self.assertRaisesRegex(ImportError, "checksum"):
            self.collect()

    def test_rejects_schema_drift_and_mismatched_credential_hash(self):
        self.prepare()
        with self.connect() as connection:
            connection.execute(sql.SQL("DELETE FROM {} WHERE component = 'auth'").format(
                sql.Identifier(self.schema, "schema_migrations")))
            with self.assertRaisesRegex(ImportError, "migrations do not match"):
                import_rows(connection, self.collect(), apply=True, schema=self.schema)
        original = self.auth.read_text(encoding="utf-8")
        self.auth.write_text(original.replace("a" * 64, "c" * 64, 1), encoding="utf-8")
        with self.assertRaisesRegex(ImportError, "mismatched"):
            self.collect()
