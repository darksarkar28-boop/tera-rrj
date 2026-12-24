import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import bundle
import fixture
import worker


class TestAppliance(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.pdf=self.root/"sample.pdf"
        self.pdf.write_bytes(fixture.pdf_fixture())

    def test_actual_pdfium_and_onnx_cpu(self):
        for page,expected in [(1,0.0),(2,0.5),(3,1.0)]:
            result=worker.run_page(self.pdf,page,"cpu_fallback",False)
            self.assertAlmostEqual(result["ink_density"],expected,places=6)
            self.assertEqual(result["page_count"],3)
            self.assertEqual(result["effective_backend"],"cpu_fallback")
            self.assertEqual(result["source_sha256"],hashlib.sha256(self.pdf.read_bytes()).hexdigest())
            self.assertIsNone(result["network_isolation"]["observed_nonloopback_tx_packets"])
            self.assertFalse(result["ocr_performed"])
            self.assertFalse(result["fips_validated"])

    def test_actual_provider_fallback(self):
        result=worker.run_page(self.pdf,2,"tensorrt",False)
        self.assertEqual(result["effective_backend"],"cpu_fallback")
        self.assertEqual([a["outcome"] for a in result["attempts"]],
                         ["provider_unavailable","provider_unavailable","inference_passed"])
        self.assertAlmostEqual(result["ink_density"],0.5,places=6)

    def test_refuses_bad_pdf_page_symlink_and_tampered_model(self):
        for page in [0,4,True]:
            with self.assertRaises(ValueError):
                worker.run_page(self.pdf,page,"cpu_fallback",False)
        bad=self.root/"bad.pdf"
        bad.write_bytes(b"not a PDF")
        with self.assertRaises(ValueError):
            worker.read_pdf(bad)
        link=self.root/"link.pdf"
        link.symlink_to(self.pdf)
        with self.assertRaises(OSError):
            worker.read_pdf(link)
        (self.root/"page-density.onnx.b64").write_text("YQ==")
        with patch.object(worker,"MODEL_DIR",self.root):
            with self.assertRaises(ValueError):
                worker.verified_model()

    def test_all_provider_failure_refuses_not_fake_result(self):
        raster,_=worker.rasterize(self.pdf.read_bytes(),2)
        with patch.object(worker.ort,"InferenceSession",side_effect=RuntimeError("injected error")):
            with self.assertRaises(RuntimeError):
                worker.infer(worker.verified_model(),raster,"cpu_fallback")

    def test_bundle_integrity_and_compose_policy(self):
        identity="sha256:"+"b"*64
        tag="tera-rrj-sovereign:sha-"+"b"*64
        archive=self.root/"image.tar"
        archive.write_bytes(b"test archive bytes, not actual image")
        policy=bundle.compose(tag)
        compose_bytes=bundle.encode(policy)
        conf=policy["services"]["document-probe"]
        self.assertEqual(conf["network_mode"],"none")
        self.assertEqual(conf["pull_policy"],"never")
        self.assertTrue(conf["read_only"])
        self.assertEqual(conf["cap_drop"],["ALL"])
        (self.root/"compose.json").write_bytes(compose_bytes)
        manifest={"format":"r34-f62-offline-v1","base":bundle.BASE,"platform":"linux/amd64",
                  "image_id":identity,"tag":tag,"archive_sha256":bundle.sha_file(archive),
                  "compose_sha256":hashlib.sha256(compose_bytes).hexdigest()}
        raw=bundle.encode(manifest)
        (self.root/"bundle.json").write_bytes(raw)
        digest=hashlib.sha256(raw).hexdigest()
        self.assertEqual(bundle.verify(self.root,digest)["tag"],tag)
        with self.assertRaises(ValueError):
            bundle.verify(self.root,"0"*64)
        archive.write_bytes(b"corrupted")
        with self.assertRaises(ValueError):
            bundle.verify(self.root,digest)
        archive.write_bytes(b"test archive bytes, not actual image")
        conf["network_mode"]="host"
        (self.root/"compose.json").write_bytes(bundle.encode(policy))
        with self.assertRaises(ValueError):
            bundle.verify(self.root,digest)

    def test_network_check_fails_closed_outside_namespace(self):
        with patch.object(worker.socket,"if_nameindex",return_value=[(1,"lo"),(2,"eth0")]):
            with self.assertRaises(RuntimeError):
                worker.network_snapshot()

if __name__=="__main__":
    unittest.main()
