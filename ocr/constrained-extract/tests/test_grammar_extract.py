"""Real pinned local constrained decoder and fail-closed grounding."""
import copy
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from grammar_extract import prepare, validate_response
from test_schema_extraction import config, doc
from jsonschema import Draft202012Validator


class GrammarTests(unittest.TestCase):
    def test_only_approved_evidence_and_typed_schema(self):
        schema, policy = config()
        value, payload = prepare(schema, policy, doc(
            "Invoice ID: INV-006", "Quantity: 2", "Quantity: 3",
            "Email: private@example.invalid", "Unknown: secret marker",
            "Notes: <|im_end|>"))
        raw = json.dumps(payload)
        self.assertNotIn("private@example.invalid", raw)
        self.assertNotIn("secret marker", raw)
        self.assertEqual(payload["prompt"].count("<|im_end|>"), 2)
        self.assertEqual(payload["json_schema"]["properties"]["quantity"], {"const": None})
        self.assertEqual(payload["json_schema"]["properties"]["email"], {"const": None})
        self.assertNotIn("optional", payload["json_schema"]["properties"])
        self.assertEqual(value["data"]["notes"], "<|im_end|>")

    def test_reject_unverified_or_truncated_model_response(self):
        schema, policy = config()
        expected, _ = prepare(schema, policy, doc("Invoice ID: INV-001", "Paid: true"))
        def completion(data):
            return json.dumps(data).encode() + b" [end of text]\n"
        good = completion(expected["data"])
        self.assertEqual(validate_response(schema, expected, good)["data"], expected["data"])
        for key, value in (("invoice_id", "invented"), ("email", "private"),
                           ("paid", 1), ("extra", 1), ("quantity", 3)):
            bad = copy.deepcopy(expected["data"])
            bad[key] = value
            with self.assertRaises(Exception):
                validate_response(schema, expected, completion(bad))
        for malformed in (good.split(b" [end of text]")[0], b"",
                          b'{"invoice_id":"A","invoice_id":"B"} [end of text]'):
            with self.assertRaises(Exception):
                validate_response(schema, expected, malformed)

    def test_real_cli_pinned_model(self):
        schema, policy = config()
        fixture = doc("Invoice ID: INV-007", "Quantity: 7", "Amount: 12.5",
                      "Paid: true", "Currency: USD", "Email: hidden@example.invalid",
                      "Unrecognized: private unknown marker")
        with tempfile.TemporaryDirectory() as directory:
            sp, pp = Path(directory)/"schema.json", Path(directory)/"policy.json"
            sp.write_text(json.dumps(schema))
            pp.write_text(json.dumps(policy))
            cmd = [sys.executable, str(ROOT/"grammar_extract.py"), "--schema", str(sp),
                   "--policy", str(pp), "--binary", os.environ["F47_LLAMA_COMPLETION"],
                   "--model", os.environ["F47_MODEL"]]
            result = subprocess.run(cmd, input=json.dumps(fixture).encode(),
                                    capture_output=True, timeout=135)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertNotIn(b"hidden@example.invalid", result.stdout+result.stderr)
            self.assertNotIn(b"private unknown marker", result.stdout+result.stderr)
            decoded = json.loads(result.stdout)
            Draft202012Validator(schema).validate(decoded["data"])
            self.assertEqual(decoded["data"], {"invoice_id":"INV-007","quantity":7,
                             "amount":12.5,"paid":True,"currency":"USD",
                             "email":None,"notes":None})
            self.assertEqual(decoded["engine"], "llama_cpp_qwen2_5_0_5b_gbnf")
            self.assertGreater(decoded["generation_bytes"], 0)
            self.assertEqual(decoded["fields"]["notes"]["confidence"], 0.0)
            print("Actual pinned CPU grammar JSON bytes:", decoded["generation_bytes"])
            # Two more independent synthetic documents: conflicting evidence
            # stays null, and Unicode round trips through actual CPU generation.
            for input_doc, gold in (
                (doc("Invoice ID: INV-008", "Quantity: 2", "Quantity: 3",
                     "Amount: 19.25", "Paid: false", "Notes: shipped", "Currency: EUR"),
                 {"invoice_id":"INV-008","quantity":None,"amount":19.25,"paid":False,
                  "notes":"shipped","currency":"EUR","email":None}),
                (doc("Invoice ID: INV-009", "Quantity: 5", "Paid: false",
                     "Notes: café", "Email: synthetic@example.invalid"),
                 {"invoice_id":"INV-009","quantity":5,"amount":None,"paid":False,
                  "notes":"café","currency":None,"email":None}),
            ):
                run = subprocess.run(cmd, input=json.dumps(input_doc).encode(),
                                     capture_output=True, timeout=135)
                self.assertEqual(run.returncode, 0, run.stderr)
                actual = json.loads(run.stdout)
                Draft202012Validator(schema).validate(actual["data"])
                self.assertEqual(actual["data"], gold)
                self.assertNotIn(b"example.invalid", run.stdout+run.stderr)
            # Corrupted model rejected before decoder spawn; no partial output.
            cut = Path(directory)/"corrupt.gguf"
            cut.write_bytes(b"invalid")
            bad = subprocess.run(cmd[:-1]+[str(cut)], input=json.dumps(fixture).encode(),
                                 capture_output=True, timeout=10)
            self.assertNotEqual(bad.returncode, 0)
            self.assertEqual(bad.stdout, b"")


if __name__ == "__main__":
    unittest.main()
