"""Regression tests for dataset tools. Build the debug CLI, then run this file."""

import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent.parent


class DatasetToolsTests(unittest.TestCase):
    def setUp(self):
        self.work = tempfile.TemporaryDirectory(prefix="pdfocr-dataset-test-")
        self.addCleanup(self.work.cleanup)
        self.directory = Path(self.work.name)
        source = self.directory / "source"
        source.mkdir()
        shutil.copyfile(ROOT / "integration_tests_data/sample.pdf", source / 'sample "quoted".pdf')
        self.dataset = self.directory / "dataset"
        self.env = {
            **os.environ,
            "PDFOCR_BIN": os.environ.get("PDFOCR_BIN", str(ROOT / "target/debug/pdfocr")),
        }
        result = self.run_script("create-dataset.sh", self.dataset, source)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def run_script(self, name, *arguments):
        return subprocess.run(
            ["bash", str(ROOT / "scripts" / name), *map(str, arguments)],
            cwd=ROOT,
            env=self.env,
            capture_output=True,
            text=True,
            check=False,
        )

    def test_quoted_filename_compares_without_changes(self):
        result = self.run_script("compare-dataset.sh", self.dataset)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("No changes detected", result.stdout)
        self.assertNotIn("jq: error", result.stderr)

    def test_changed_output_is_detected(self):
        metadata = self.dataset / "metadata.jsonl"
        entry = json.loads(metadata.read_text())
        entry["output_text"] = "intentionally different baseline"
        metadata.write_text(json.dumps(entry) + "\n")
        result = self.run_script("compare-dataset.sh", self.dataset)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("[CHANGED]", result.stdout)
        self.assertNotIn("jq: error", result.stderr)

    def test_malformed_metadata_reports_error(self):
        (self.dataset / "metadata.jsonl").write_text("not JSON\n")
        result = self.run_script("compare-dataset.sh", self.dataset)
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertNotIn("No changes detected", result.stdout)

    def test_missing_final_newline_still_counts_entry(self):
        metadata = self.dataset / "metadata.jsonl"
        metadata.write_text(metadata.read_text().rstrip("\n"))
        result = self.run_script("compare-dataset.sh", self.dataset)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("Loaded 1 expected entries", result.stdout)


if __name__ == "__main__":
    unittest.main()
