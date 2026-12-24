"""Real JSON Schema validation, typed extraction, masking and review tests."""
import copy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from extract_schema import compile_plan, extract, strict_json
from jsonschema import Draft202012Validator


def config():
    schema={"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object",
            "additionalProperties":False,
            "required":["invoice_id","quantity","amount","paid","email","notes"],
            "properties":{
                "invoice_id":{"type":"string","maxLength":24},
                "quantity":{"type":["integer","null"],"minimum":1,"maximum":1000},
                "amount":{"type":["number","null"],"minimum":0,"maximum":10000},
                "paid":{"type":["boolean","null"]},
                "email":{"type":["string","null"]},
                "notes":{"type":["string","null"],"maxLength":70},
                "currency":{"type":["string","null"],"enum":["USD","EUR",None]},
                "optional":{"type":"string","maxLength":10},
            }}
    names={"invoice_id":["Invoice ID","Invoice No"],"quantity":["Quantity"],"amount":["Amount"],
           "paid":["Paid"],"email":["Email"],"notes":["Notes"],"currency":["Currency"],
           "optional":["Optional"]}
    policy={"fields":{name:{"release":name!="email","labels":labels} for name,labels in names.items()}}
    return schema,policy


def doc(*texts):
    return {"lines":[{"page":1+i//5,"text":text} for i,text in enumerate(texts)]}


class SchemaTests(unittest.TestCase):
    def test_real_cli_and_independent_validation(self):
        schema,policy=config()
        input=doc("Invoice No: INV-001", "Quantity: 7", "Amount: 249.75", "Paid: false",
                  "Email: synthetic@example.invalid", "Notes: delivered",
                  "Currency: USD", "Unknown: do not copy this")
        with tempfile.TemporaryDirectory() as d:
            sp,pp=Path(d)/"schema.json",Path(d)/"policy.json"
            sp.write_text(json.dumps(schema));pp.write_text(json.dumps(policy))
            cmd=[sys.executable,str(ROOT/"extract_schema.py"),"--schema",str(sp),"--policy",str(pp)]
            result=subprocess.run(cmd,input=json.dumps(input).encode(),capture_output=True,timeout=20)
            self.assertEqual(result.returncode,0,result.stderr)
            self.assertNotIn(b"synthetic@example.invalid",result.stdout+result.stderr)
            self.assertNotIn(b"do not copy this",result.stdout+result.stderr)
            decoded=json.loads(result.stdout)
            Draft202012Validator(schema).validate(decoded["data"])
            self.assertEqual(decoded["data"],{"invoice_id":"INV-001","quantity":7,"amount":249.75,
                            "paid":False,"email":None,"notes":"delivered","currency":"USD"})
            self.assertEqual(decoded["fields"]["email"]["status"],"policy_masked")
            self.assertEqual(decoded["fields"]["invoice_id"]["evidence"],[{"page":1,"line_ordinal":1}])
            self.assertEqual(decoded["fields"]["currency"]["evidence"],[{"page":2,"line_ordinal":7}])
            self.assertEqual(decoded["confidence_kind"],"heuristic_not_calibrated")
            # Non-null required field genuinely missing: no partial JSON or source leak.
            failure=subprocess.run(cmd,input=json.dumps(doc("Notes: confidential test marker")).encode(),
                                   capture_output=True,timeout=20)
            self.assertNotEqual(failure.returncode,0)
            self.assertEqual(failure.stdout,b"")
            self.assertNotIn(b"confidential test marker",failure.stderr)

    def test_missing_conflicts_type_constraints_and_pattern_guard(self):
        schema,policy=config()
        result=extract(schema,policy,doc("Invoice ID: INV-002","Quantity: 2","Quantity: 3",
                        "Amount: 100000.00","Paid: yes","Notes: synthetic@example.invalid",
                        "Currency: GBP","Email: hidden@example.invalid"))
        self.assertEqual(result["data"],{"invoice_id":"INV-002","quantity":None,"amount":None,
                         "paid":None,"notes":None,"email":None,"currency":None})
        expected={"quantity":"conflicting_evidence_review","amount":"invalid_value_review",
                  "paid":"invalid_value_review","notes":"sensitive_pattern_review","currency":"invalid_value_review",
                  "optional":"missing"}
        for key,status in expected.items():
            self.assertEqual(result["fields"][key]["status"],status)
            self.assertTrue(result["fields"][key]["review_required"])
            self.assertLess(result["fields"][key]["confidence"],.7)
            self.assertEqual(result["fields"][key]["evidence"],[])
        self.assertNotIn("example.invalid",json.dumps(result))
        Draft202012Validator(schema).validate(result["data"])

    def test_unsupported_schema_and_config_fail_closed(self):
        schema,policy=config()
        for modify in [
            lambda s:s.update({"additionalProperties":True}),
            lambda s:s.update({"$ref":"https://invalid.example/schema"}),
            lambda s:s["properties"]["invoice_id"].update({"pattern":"(a+)+"}),
            lambda s:s["properties"]["invoice_id"].update({"type":"array"}),
            lambda s:s["properties"]["email"].update({"type":"string"}),
        ]:
            bad=copy.deepcopy(schema);modify(bad)
            with self.assertRaises(Exception):
                compile_plan(bad,policy)
        bad=copy.deepcopy(policy);bad["fields"].pop("email")
        with self.assertRaises(ValueError):compile_plan(schema,bad)
        bad=copy.deepcopy(policy);bad["fields"]["email"]["labels"]=["Invoice ID"]
        with self.assertRaises(ValueError):compile_plan(schema,bad)
        for raw in [b'{"lines":[],"lines":[]}',b'{"value":NaN}',b'{"value":1e999}']:
            with self.assertRaises(ValueError):strict_json(raw)

    def test_independent_fixture_field_f1_not_caller_claim(self):
        schema,policy=config()
        fixtures=[
            (doc("Invoice ID: INV-003","Quantity: 3","Amount: 12.5","Paid: true","Currency: EUR"),
             {"invoice_id":"INV-003","quantity":3,"amount":12.5,"paid":True,"currency":"EUR"}),
            (doc("Invoice No: INV-004","Quantity: 19","Amount: 200.00","Paid: false","Notes: shipped"),
             {"invoice_id":"INV-004","quantity":19,"amount":200.0,"paid":False,"notes":"shipped"}),
            (doc("Invoice ID: INV-005","Qty: 4","Currency: USD","Amount: 4.1"),
             {"invoice_id":"INV-005","quantity":4,"currency":"USD","amount":4.1}),
        ]
        tp=fp=fn=0
        for input,gold in fixtures:
            result=extract(schema,policy,input)
            Draft202012Validator(schema).validate(result["data"])
            predicted={k:v for k,v in result["data"].items() if v is not None}
            tp+=sum(k in gold and gold[k]==v for k,v in predicted.items())
            fp+=sum(k not in gold or gold[k]!=v for k,v in predicted.items())
            fn+=sum(k not in predicted or predicted[k]!=v for k,v in gold.items())
        f1=2*tp/(2*tp+fp+fn)
        self.assertEqual((tp,fp,fn),(13,0,1))
        self.assertAlmostEqual(f1,26/27)
        print("Synthetic labeled forms: "+json.dumps({"cases":len(fixtures),"tp":tp,"fp":fp,"fn":fn,"field_f1":f1}),flush=True)


if __name__=="__main__":
    unittest.main()
