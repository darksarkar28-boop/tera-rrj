"""Exercise the real PP-OCR models, explicit primary routing and real fallback."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from PIL import Image, ImageDraw, ImageFont

from test_local_recognition import ROOT, NOTO, CJK, render, raster
from cer import evaluate

MODELS = os.environ.get("RRJ_ONNX_MODELS")
TESSDATA = os.environ.get("RRJ_TESSDATA_DIR")


class OnnxLineTests(unittest.TestCase):
    def call(self, image, langs, models=MODELS, tess=TESSDATA):
        self.assertTrue(models and tess)
        args = [sys.executable, str(ROOT / "recognize_line.py"),
                "--onnx-models", str(models), "--models", str(tess)]
        for lang in langs:
            args.extend(["--language", lang])
        return subprocess.run(args, input=image, capture_output=True, timeout=60)

    def test_official_onnx_models_and_cpu_fallback_on_same_labeled_fixtures(self):
        specs = [
            ("hin", "भारत का संविधान", NOTO / "NotoSansDevanagari-Regular.ttf", 64),
            ("tam", "தமிழ் மொழி அழகானது", NOTO / "NotoSansTamil-Regular.ttf", 52),
            ("pan", "ਪੰਜਾਬੀ ਭਾਸ਼ਾ", NOTO / "NotoSansGurmukhi-Regular.ttf", 64),
            ("ara", "السلام عليكم ورحمة الله", NOTO / "NotoSansArabic-Regular.ttf", 52),
            ("urd", "اردو زبان", NOTO / "NotoNastaliqUrdu-Regular.ttf", 64),
            ("chi_sim", "中文文字识别", CJK, 64),
            ("chi_tra", "中文文字識別", CJK, 64),
            ("jpn", "日本語の文章です", CJK, 52),
            ("kor", "한국어 문자 인식", CJK, 64),
        ]
        samples, primary_count = [], 0
        for lang, gold, font, size in specs:
            with self.subTest(language=lang):
                result = self.call(render(gold, font, size), [lang])
                self.assertEqual(result.returncode, 0, result.stderr)
                output = json.loads(result.stdout)
                if lang == "pan":
                    self.assertEqual(output["engine"], "tesseract_lstm_cpu_fallback")
                    self.assertEqual(output["fallback_reason"], "unsupported_primary_language_mix")
                else:
                    # Every primary family must actually be exercised. An
                    # uncertain Urdu sample may fall back, as it is especially hard.
                    if lang != "urd":
                        self.assertIsNone(output["fallback_reason"], output)
                    if output["fallback_reason"] is None:
                        self.assertTrue(output["engine"].endswith("_onnx_cpu"))
                        primary_count += 1
                item = {"id": lang, "reference": gold, "prediction": output["text"]}
                self.assertLessEqual(evaluate([item])["cer_percent"], 50)
                samples.append(item)
        page = Image.new("L", (900, 200), 255)
        draw = ImageDraw.Draw(page)
        draw.text((40, 35), specs[0][1], font=ImageFont.truetype(str(specs[0][2]), 64,
                  layout_engine=ImageFont.Layout.RAQM), fill=0)
        draw.text((570, 35), "Invoice 123", font=ImageFont.truetype(str(NOTO / "NotoSans-Regular.ttf"), 52), fill=0)
        mixed = self.call(raster(page), ["hin", "eng"])
        self.assertEqual(mixed.returncode, 0, mixed.stderr)
        actual = json.loads(mixed.stdout)
        self.assertIsNone(actual["fallback_reason"])
        self.assertTrue(actual["engine"].startswith("devanagari_PP-OCRv5"))
        primary_count += 1
        samples.append({"id":"hin-eng", "reference":specs[0][1]+" Invoice 123", "prediction":actual["text"]})
        self.assertGreaterEqual(primary_count, 8)
        report = evaluate(samples)
        self.assertEqual(report["count"], 10)
        self.assertLessEqual(report["cer_percent"], 20)  # smoke only, not roadmap SLA
        print("Synthetic routed OCR fixture CER:", json.dumps(report, ensure_ascii=False),
              "primary_count", primary_count, flush=True)

    def test_missing_primary_falls_back_but_corrupted_or_incomplete_model_fails(self):
        data = render("भारत का संविधान", NOTO / "NotoSansDevanagari-Regular.ttf", 64)
        with tempfile.TemporaryDirectory() as d:
            missing = self.call(data, ["hin"], d)
            self.assertEqual(missing.returncode, 0, missing.stderr)
            self.assertEqual(json.loads(missing.stdout)["fallback_reason"], "primary_not_installed")
            directory = Path(d) / "devanagari_PP-OCRv5_mobile_rec_onnx"
            directory.mkdir()
            (directory / "inference.onnx").write_bytes(b"corrupt")
            incomplete = self.call(data, ["hin"], d)
            self.assertNotEqual(incomplete.returncode, 0)
            self.assertEqual(incomplete.stdout, b"")
            (directory / "inference.yml").write_bytes(b"corrupt")
            corrupted = self.call(data, ["hin"], d)
            self.assertNotEqual(corrupted.returncode, 0)
            self.assertEqual(corrupted.stdout, b"")

    def test_blank_and_invalid_input_fail_without_output(self):
        for data, langs in ((b"not a raster", ["hin"]), (raster(Image.new("L",(200,80),255)), ["hin"]),
                            (raster(Image.new("L",(200,80),255)), ["hin","hin"])):
            result = self.call(data, langs)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(result.stdout, b"")


if __name__ == "__main__":
    unittest.main()
