import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


class TestR34F02Contract(unittest.TestCase):
    def test_crate_files_and_no_forbidden_shortcuts(self):
        crate_dir = ROOT / "core/table-to-markdown-html-csv"
        self.assertTrue((crate_dir / "Cargo.toml").is_file())
        rs_files = sorted(crate_dir.rglob("*.rs"))
        self.assertGreater(len(rs_files), 0)
        forbidden = ["fnv1a", "md5::", "x-actor-roles", "x-actor-permissions", "#[ignore]"]
        for rs in rs_files:
            text = rs.read_text(encoding="utf-8")
            for bad in forbidden:
                self.assertNotIn(bad, text, f"Forbidden token {bad} found in {rs}")

    def test_foundation_sql_migration_is_idempotent(self):
        mig = ROOT / "core/kernel/migrations/0001_tera_rrj_batch1_tables.sql"
        self.assertTrue(mig.is_file(), f"Missing migration {mig}")
        sql = mig.read_text(encoding="utf-8")
        self.assertIn("CREATE TABLE IF NOT EXISTS", sql)
        self.assertIn("CREATE INDEX IF NOT EXISTS", sql)
        self.assertIn("tenant_id", sql)


if __name__ == "__main__":
    unittest.main()
