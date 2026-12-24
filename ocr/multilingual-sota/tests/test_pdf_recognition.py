"""Exercise actual image-only PDFs, range pagination and failure atomicity."""
from io import BytesIO
import json
import os
import subprocess
import sys
import unittest

from PIL import Image
from test_onnx_page import make_page
from test_local_recognition import ROOT, NOTO
from cer import evaluate

MODELS = os.environ.get("RRJ_ONNX_MODELS")
TESSDATA = os.environ.get("RRJ_TESSDATA_DIR")


def pdf_fixture():
    font = NOTO / "NotoSansDevanagari-Regular.ttf"
    texts = ["भारत का संविधान", "नमस्ते दुनिया"]
    pages = []
    for text in texts:
        data, _ = make_page([(text, font)])
        pixels = data.split(b"\n", 3)[3]
        pages.append(Image.frombytes("L", (1100, 650), pixels).convert("RGB"))
    pages.append(Image.new("RGB", (1100, 650), "white"))
    out = BytesIO()
    pages[0].save(out, format="PDF", save_all=True, append_images=pages[1:], resolution=144)
    return out.getvalue(), texts


class PdfOcrTests(unittest.TestCase):
    def call(self, pdf, first, last):
        self.assertTrue(MODELS and TESSDATA)
        return subprocess.run([sys.executable, str(ROOT/"recognize_pdf.py"),
                               "--onnx-models", MODELS, "--models", TESSDATA,
                               "--language", "hin", "--first-page", str(first),
                               "--last-page", str(last)],
                              input=pdf, capture_output=True, timeout=195)

    def test_actual_multi_page_scan(self):
        pdf, texts = pdf_fixture()
        response = self.call(pdf, 1, 2)
        self.assertEqual(response.returncode, 0, response.stderr)
        result = json.loads(response.stdout)
        self.assertEqual((result["page_count"],result["first_page"],result["last_page"],
                          result["next_page"]), (3,1,2,3))
        self.assertEqual(result["coordinate_space"],"rendered_page_pixels_top_left_xyxy")
        samples = []
        for number, (page, reference) in enumerate(zip(result["pages"],texts),1):
            self.assertEqual(page["page_number"],number)
            self.assertEqual(len(page["lines"]),1)
            line = page["lines"][0]
            self.assertTrue(line["engine"].endswith("_onnx_cpu"))
            a,b,c,d = line["bbox_xyxy"]
            self.assertTrue(0 <= a < c <= page["source_width"])
            self.assertTrue(0 <= b < d <= page["source_height"])
            self.assertLessEqual(max(page["source_width"],page["source_height"]),1600)
            samples.append({"id":str(number),"reference":reference,"prediction":line["text"]})
        report = evaluate(samples)
        self.assertEqual(report["count"],2)
        self.assertLessEqual(report["cer_percent"],10)
        print("Scanned PDF CER:", json.dumps(report,ensure_ascii=False),flush=True)
        second = self.call(pdf,2,2)
        self.assertEqual(second.returncode,0,second.stderr)
        self.assertEqual(json.loads(second.stdout)["pages"],result["pages"][1:])

    def test_invalid_or_blank_page_never_emits_partial_result(self):
        pdf, _ = pdf_fixture()
        for data, first, last in [(b"bad",1,1),(pdf,0,1),(pdf,2,1),
                                  (pdf,1,4),(pdf,4,4),(pdf,2,3)]:
            response = self.call(data,first,last)
            self.assertNotEqual(response.returncode,0)
            self.assertEqual(response.stdout,b"")


if __name__ == "__main__":
    unittest.main()
