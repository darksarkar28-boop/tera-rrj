import copy
import hashlib
import os
from pathlib import Path
import tempfile
import unittest

import torch

import dataset as ds
import ranker
import studio

KEY=b"x"*32
MODEL=os.environ["R34_BASE_MODEL_DIR"]


class TestStudio(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.shared=tempfile.TemporaryDirectory()
        cls.root=Path(cls.shared.name)
        cls.store=studio.Store(cls.root,"synthetic-a",KEY)
        cls.raw=ds.canonical(ds.synthetic_documents())
        cls.result=studio.train(cls.store,MODEL,cls.raw,ranker.sha(cls.raw))
        print("Actual trained adapter:",ds.canonical(cls.result).decode(),flush=True)

    @classmethod
    def tearDownClass(cls):
        cls.shared.cleanup()

    def test_actual_pretrained_lora_grouped_holdout(self):
        r=self.result
        self.assertEqual((r["verified_samples"],r["train_samples"],r["held_out_samples"]),(50,40,10))
        self.assertEqual(r["train_groups"],4)
        self.assertEqual(r["held_out_groups"],1)
        self.assertEqual(r["training_method"],"lora")
        self.assertEqual(r["adapter_trainable_parameters"],4096)
        self.assertGreaterEqual(r["candidate"]["f1"],0.8)
        self.assertGreaterEqual(r["gain_percentage_points"],12)
        self.assertTrue(r["promotion_gate_passed"])
        root=self.root/r["artifact"]
        self.assertEqual(ranker.sha((root/"adapter.safetensors").read_bytes()),r["adapter_sha256"])
        body,head,adapter=self.store.load(r["artifact"])
        self.assertTrue(any(torch.count_nonzero(v)>0 for k,v in adapter.items() if k.endswith(".B")))
        ranker.deterministic()
        model=ranker.TinyBert(MODEL)
        docs=ds.dataset(self.raw,"synthetic-a")
        train,held=ds.split(docs)
        self.assertFalse({d["group"] for d in train}&{d["group"] for d in held})
        self.assertFalse({d["template"] for d in train}&{d["template"] for d in held})
        from evaluate import micro_f1
        refs=[d["target_span"] for d in held]
        self.assertEqual(micro_f1(ranker.predictions(model,held,head),refs),body["report"]["baseline"])
        self.assertEqual(micro_f1(ranker.predictions(model,held,head,adapter),refs),body["report"]["candidate"])

    def test_reproducibility_and_model_artifact_hash(self):
        with tempfile.TemporaryDirectory() as d:
            fresh=studio.Store(d,"synthetic-a",KEY)
            result=studio.train(fresh,MODEL,self.raw,ranker.sha(self.raw))
            self.assertEqual(result["baseline"],self.result["baseline"])
            self.assertEqual(result["candidate"],self.result["candidate"])
            self.assertEqual(result["adapter_sha256"],self.result["adapter_sha256"])
            self.assertEqual(result["artifact"],self.result["artifact"])

    def test_scope_tamper_promotion_and_rollback(self):
        digest=self.result["artifact"]
        self.assertIsNone(self.store.active())
        self.store.promote(digest,None)
        try:
            ranker.deterministic()
            model=ranker.TinyBert(MODEL)
            doc=ds.synthetic_documents()["documents"][0]
            actual=self.store.infer(model,doc["text"])
            self.assertEqual(actual["span"],doc["target_span"])
            self.assertEqual(actual["value"],doc["text"][doc["target_span"][0]:doc["target_span"][1]])
            with self.assertRaises(ranker.Refused):
                self.store.promote(digest,None) # stale compare-and-swap
            other=studio.Store(self.root,"synthetic-b",KEY)
            with self.assertRaises(ranker.Refused):
                other.promote(digest,None)
            with self.assertRaises(ranker.Refused):
                studio.Store(self.root,"synthetic-a",b"y"*32).load(digest)
            original=(self.root/digest/"adapter.safetensors").read_bytes()
            try:
                corrupted=bytearray(original);corrupted[-1]^=1
                (self.root/digest/"adapter.safetensors").write_bytes(corrupted)
                with self.assertRaises(ranker.Refused):
                    self.store.infer(model,doc["text"])
            finally:
                (self.root/digest/"adapter.safetensors").write_bytes(original)
        finally:
            self.store.promote(None,digest)
        self.assertIsNone(self.store.active())
        with self.assertRaises(ranker.Refused):
            self.store.infer(model,doc["text"])
        self.assertTrue((self.root/digest/"manifest.json").exists()) # never deleted

    def test_leakage_duplicate_and_invalid_span_refused(self):
        manifest=ds.synthetic_documents()
        cases=[]
        duplicate=copy.deepcopy(manifest)
        duplicate["documents"][1]["text"]=duplicate["documents"][0]["text"]
        duplicate["documents"][1]["target_span"]=duplicate["documents"][0]["target_span"]
        cases.append(duplicate)
        crossed=copy.deepcopy(manifest)
        crossed["documents"][0]["group"]="another-group"
        cases.append(crossed)
        bad_span=copy.deepcopy(manifest);bad_span["documents"][0]["target_span"]=[0,1]
        cases.append(bad_span)
        wrong_scope=copy.deepcopy(manifest);wrong_scope["scope"]="other";cases.append(wrong_scope)
        few=copy.deepcopy(manifest);few["documents"]=few["documents"][:49];cases.append(few)
        for candidate in cases:
            with self.assertRaises(ranker.Refused):
                ds.dataset(ds.canonical(candidate),"synthetic-a")
        with self.assertRaises(ranker.Refused):
            studio.train(self.store,MODEL,self.raw,"0"*64)
        with tempfile.TemporaryDirectory() as d:
            Path(d,"config.json").write_bytes(b"tampered")
            with self.assertRaises(ranker.Refused):
                ranker.base_bytes(d,"config.json")

    def test_cancelled_training_never_publishes(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);store=studio.Store(root,"synthetic-a",KEY)
            polls=0
            def cancel():
                nonlocal polls
                polls+=1
                return polls>3
            with self.assertRaises(ranker.Refused):
                studio.train(store,MODEL,self.raw,ranker.sha(self.raw),cancel)
            self.assertFalse(any(x.is_dir() for x in root.iterdir()))
            self.assertIsNone(store.active())

    def test_failed_holdout_cannot_promote(self):
        # Actual no-gain dataset: the generic head already extracts Total due,
        # so an adapter cannot meet the +12 point requirement.
        manifest=ds.synthetic_documents()
        for doc in manifest["documents"]:
            doc["target_span"]=next(c["span"] for c in ds.parse_candidates(doc["text"])
                                    if c["label"]=="Total due")
        raw=ds.canonical(manifest)
        with tempfile.TemporaryDirectory() as d:
            store=studio.Store(d,"synthetic-a",KEY)
            report=studio.train(store,MODEL,raw,ranker.sha(raw))
            self.assertEqual(report["baseline"]["f1"],1.0)
            print("No-gain synthetic gate refused: baseline",report["baseline"]["f1"],"candidate",report["candidate"]["f1"],flush=True)
            self.assertLess(report["gain_percentage_points"],12)
            self.assertFalse(report["promotion_gate_passed"])
            with self.assertRaises(ranker.Refused):
                store.promote(report["artifact"],None)
            self.assertIsNone(store.active())


if __name__=="__main__":
    unittest.main()
