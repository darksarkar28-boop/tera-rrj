"""Plain-cell TEDS checks and synthetic labeled outputs from actual render paths."""
import json
import os
from pathlib import Path
import subprocess
import sys
import unittest

from pdf_adapter_test import ADAPTER, HEADER, fixture, scanned_fixture

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from table_teds import evaluate  # noqa: E402

BIN = os.environ.get("RRJ_REBUILD_TABLE")
SCORER = HERE.parent / "table_teds.py"


def single(value, attributes=""):
    return f"<table><tbody><tr><td{attributes}>{value}</td></tr></tbody></table>"


def score(gold, pred, structure_only=False):
    return evaluate([{"id": "test", "reference": gold, "prediction": pred}], structure_only)["mean"]


class MetricTests(unittest.TestCase):
    def test_fractional_text_cost_and_structure_only(self):
        self.assertAlmostEqual(score(single("North"), single("Nort")), 1 - (1 / 5) / 3)
        self.assertAlmostEqual(score(single("North"), single("South")), 1 - (2 / 5) / 3)
        self.assertEqual(score(single("North"), single("South"), True), 1)
        self.assertEqual(score(single("A &amp; B"), single("A &#38; B")), 1)

    def test_cell_span_and_row_structure_cost(self):
        self.assertAlmostEqual(score(single("X", ' colspan="2"'), single("X")), 2 / 3)
        a = "<table><tbody><tr><td>A</td></tr><tr><td>B</td></tr></tbody></table>"
        b = single("A")
        self.assertAlmostEqual(score(a, b), 1 - 2 / 5)
        self.assertAlmostEqual(score(b, a), 1 - 2 / 5)
        self.assertLess(score(a, b, True), 1)

    def test_header_normalization_preserves_text(self):
        gold = "<table><thead><tr><td>Amount</td></tr></thead><tbody></tbody></table>"
        pred = gold.replace("td>", "th>")
        self.assertEqual(score(gold, pred), 1)
        self.assertLess(score(gold, pred.replace("Amount", "Account")), 1)

    def test_missing_and_invalid_predictions_count_as_zero(self):
        gold = single("A")
        report = evaluate([
            {"id": "ok", "reference": gold, "prediction": gold},
            {"id": "missing", "reference": gold},
            {"id": "invalid", "reference": gold, "prediction": "<script>ignored</script>"},
        ])
        self.assertEqual(report["count"], 3)
        self.assertAlmostEqual(report["mean"], 1 / 3)
        self.assertEqual([s["prediction_valid"] for s in report["samples"]], [True, False, False])

    def test_invalid_reference_duplicate_ids_and_unsupported_input_fail(self):
        for samples in (
            [{"id": "bad", "reference": "<table></table>"}],
            [{"id": "bad", "reference": single("<b>X</b>")}],
            [{"id": "bad", "reference": single("x" * 513)}],
            [{"id": "same", "reference": single("X")}, {"id": "same", "reference": single("Y")}],
            [{"id": "bad", "reference": single("X"), "score": 1}],
        ):
            with self.subTest(count=len(samples)), self.assertRaises(ValueError):
                evaluate(samples)

    def test_cli_outputs_scores_not_document_content(self):
        request = {"samples": [{"id": "sample", "reference": single("PrivateSynthetic"),
                                "prediction": single("PrivateSynthetic")}]}
        result = subprocess.run([sys.executable, str(SCORER)], input=json.dumps(request).encode(),
                                capture_output=True, check=True, timeout=10)
        self.assertNotIn(b"PrivateSynthetic", result.stdout)
        self.assertEqual(json.loads(result.stdout)["mean"], 1)


class EndToEndLabeledTests(unittest.TestCase):
    def render(self, request):
        self.assertTrue(BIN, "set RRJ_REBUILD_TABLE to the compiled binary")
        output = subprocess.run([BIN], input=request, capture_output=True, check=True, timeout=10)
        tables = json.loads(output.stdout)
        self.assertEqual(len(tables), 1)
        return tables[0]["content"]

    def from_pdf(self, pdf, ocr=False):
        args = ["--auto-region", "--header", "Account", "--header", "Total",
                "--format", "html", "--join-pages"]
        result = subprocess.run([sys.executable, str(ADAPTER), *args, *(["--ocr-english"] if ocr else [])],
                                input=pdf, capture_output=True, check=True, timeout=65)
        return self.render(result.stdout)

    def test_hand_labeled_digital_scanned_and_merged_fragments(self):
        # Expected HTML is independently specified, not copied from predictions.
        first = HEADER + [(25, 85, "North"), (160, 85, "120")]
        second = HEADER + [(25, 85, "South"), (160, 85, "800")]
        expected = ("<table><thead><tr><td>Account</td><td>Total</td></tr></thead>"
                    "<tbody><tr><td>North</td><td>120</td></tr><tr><td>South</td><td>800</td></tr></tbody></table>")
        expected_span = ("<table><thead><tr><td>Account</td><td>Total</td></tr></thead>"
                         '<tbody><tr><td colspan="2">Combined</td></tr><tr><td>South</td><td>800</td></tr></tbody></table>')
        fragments = {"format": "html", "pages": [
            {"page": 1, "headers": ["Account", "Total"], "rows": [[{"text": "Combined", "colspan": 2}]]},
            {"page": 2, "continues_previous": True, "headers": ["Account", "Total"],
             "rows": [[{"text": "South"}, {"text": "800"}]]},
        ]}
        ruled_entries = HEADER + [(25, 85, "Combined")]
        ruled_edges = [(20, 30, 240, 30), (20, 65, 240, 65), (20, 105, 240, 105),
                       (20, 30, 20, 105), (240, 30, 240, 105), (120, 30, 120, 65)]
        ruled_pdf = fixture([ruled_entries], [ruled_edges])
        ruled_args = ["--columns", "20", "120", "240", "--top", "30", "--bottom", "105",
                      "--header", "Account", "--header", "Total", "--format", "html", "--ruled"]
        ruled_request = subprocess.run([sys.executable, str(ADAPTER), *ruled_args],
                                       input=ruled_pdf, capture_output=True, check=True, timeout=65)
        expected_ruled = ("<table><thead><tr><td>Account</td><td>Total</td></tr></thead>"
                          '<tbody><tr><td colspan="2">Combined</td></tr></tbody></table>')
        samples = [
            {"id": "digital-pdf", "reference": expected,
             "prediction": self.from_pdf(fixture([first, second]))},
            {"id": "scanned-pdf", "reference": expected,
             "prediction": self.from_pdf(scanned_fixture([first, second]), True)},
            {"id": "structured-span", "reference": expected_span,
             "prediction": self.render(json.dumps(fragments).encode())},
            {"id": "ruled-digital-pdf", "reference": expected_ruled,
             "prediction": self.render(ruled_request.stdout)},
        ]
        report = evaluate(samples)
        self.assertEqual(report["count"], 4)
        self.assertEqual(report["mean"], 1.0)
        for row in report["samples"]:
            self.assertEqual(row["score"], 1.0, row["id"])
        print("Synthetic labeled fixture TEDS:", json.dumps(report, separators=(",", ":")), flush=True)


if __name__ == "__main__":
    unittest.main()
