import tempfile
import unittest
from pathlib import Path

from check_stacked_features import EvidenceError, cargo_counts, python_counts, select


class StandaloneChecks(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.contract = "scripts/ci/test_r34_f05_contract.py"
        for path, body in [
            ("Cargo.toml", "[workspace]\n"),
            ("core/auth/Cargo.toml", '[package]\nname="tera-rrj-auth"\n'),
            ("core/f05/Cargo.toml", '[package]\nname="tera-rrj-f05"\n[workspace]\n'),
            (self.contract, ""),
        ]:
            file = self.root / path
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_text(body, encoding="utf-8")

    def test_source_edit_finds_its_standalone_manifest(self):
        manifests, contracts = select(
            self.root, ["core/auth/src/lib.rs", "core/f05/src/lib.rs",
                        "core/f05/Cargo.toml", self.contract], "feat/r34-f05-searchable")
        self.assertEqual([path.as_posix() for path in manifests], ["core/f05/Cargo.toml"])
        self.assertEqual([path.as_posix() for path in contracts], [self.contract])

    def test_requires_own_contract_and_package_on_feature_branches(self):
        for paths in ([self.contract], ["core/f05/src/lib.rs"], []):
            with self.assertRaisesRegex(EvidenceError, "needs a changed standalone feature crate"):
                select(self.root, paths, "feat/r34-f05-searchable")

    def test_foundation_only_diff_needs_no_standalone_suite(self):
        self.assertEqual(select(self.root, ["core/auth/src/lib.rs"], "prod/foundation-80pr"),
                         ([], []))

    def test_deleted_contract_does_not_count(self):
        (self.root / self.contract).unlink()
        with self.assertRaises(EvidenceError):
            select(self.root, ["core/f05/src/lib.rs", self.contract], "feat/r34-f05-searchable")

    def test_test_report_needs_real_passing_tests(self):
        good = "test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured;"
        cargo_counts(good)
        python_counts("Ran 2 tests in 0.001s\n\nOK\n")
        for log in ("", good.replace("2 passed", "0 passed"),
                    good.replace("0 ignored", "1 ignored"), good.replace("0 failed", "1 failed")):
            with self.assertRaises(EvidenceError):
                cargo_counts(log)
        for log in ("", "Ran 0 tests in 0.001s\nOK\n", "Ran 2 tests in 0.001s\nOK (skipped=1)\n"):
            with self.assertRaises(EvidenceError):
                python_counts(log)
