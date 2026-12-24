"""Render synthetic gold strings, call the production CLI, then score its output."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from PIL import Image, ImageDraw, ImageFont, features

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from cer import evaluate  # noqa: E402

MODELS = os.environ.get("RRJ_TESSDATA_DIR")
NOTO = Path("/usr/share/fonts/truetype/noto")
CJK = Path("/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc")


def raster(image):
    return f"P5\n{image.width} {image.height}\n255\n".encode() + image.tobytes()


def render(text, font, size):
    face = ImageFont.truetype(str(font), size, layout_engine=ImageFont.Layout.RAQM)
    x0, y0, x1, y1 = face.getbbox(text)
    page = Image.new("L", (x1-x0+100, y1-y0+100), 255)
    ImageDraw.Draw(page).text((50-x0, 50-y0), text, font=face, fill=0)
    return raster(page)


class RecognitionTests(unittest.TestCase):
    def call(self, data, languages, models=MODELS):
        self.assertTrue(models, "RRJ_TESSDATA_DIR must point to the pinned test models")
        cmd = [sys.executable, str(ROOT / "recognize.py"), "--models", str(models)]
        for lang in languages:
            cmd.extend(["--language", lang])
        return subprocess.run(cmd, input=data, capture_output=True, timeout=35)

    def test_all_language_models_and_mixed_script_produce_measured_text(self):
        self.assertTrue(features.check("raqm"), "Unicode shaping required")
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
        samples = []
        for lang, gold, font, size in specs:
            with self.subTest(language=lang):
                response = self.call(render(gold, font, size), [lang])
                # A real decoder must return nonempty semantically close text;
                # permissive smoke bounds are explicitly not the roadmap SLA.
                self.assertEqual(response.returncode, 0, response.stderr)
                decoded = json.loads(response.stdout)
                self.assertEqual(decoded["engine"], "tesseract_lstm_cpu_fallback")
                self.assertEqual(decoded["languages"], [lang])
                item = {"id": lang, "reference": gold, "prediction": decoded["text"]}
                self.assertLessEqual(evaluate([item])["cer_percent"], 50)
                samples.append(item)

        page = Image.new("L", (900, 200), 255)
        draw = ImageDraw.Draw(page)
        draw.text((40, 35), specs[0][1], font=ImageFont.truetype(str(specs[0][2]), 64,
                    layout_engine=ImageFont.Layout.RAQM), fill=0)
        draw.text((570, 35), "Invoice 123", font=ImageFont.truetype(str(NOTO / "NotoSans-Regular.ttf"), 52), fill=0)
        mixed = self.call(raster(page), ["hin", "eng"])
        self.assertEqual(mixed.returncode, 0, mixed.stderr)
        parsed = json.loads(mixed.stdout)
        self.assertEqual(parsed["languages"], ["hin", "eng"])
        sample = {"id": "hin-eng", "reference": specs[0][1] + " Invoice 123",
                  "prediction": parsed["text"]}
        self.assertLessEqual(evaluate([sample])["cer_percent"], 35)
        samples.append(sample)
        report = evaluate(samples)
        self.assertEqual(report["count"], 10)
        print("Synthetic OCR fixture CER:", json.dumps(report, ensure_ascii=False), flush=True)

    def test_rejects_invalid_rasters_language_and_tampered_model(self):
        good = render("भारत का संविधान", NOTO / "NotoSansDevanagari-Regular.ttf", 64)
        for data, langs in ((b"bad", ["hin"]), (b"P5\n12000 12000\n255\n", ["hin"]),
                            (good+b"extra", ["hin"]), (good, ["hin", "hin"]),
                            (good, ["unsupported"]), (good, ["hin", "eng", "ara", "tam"])):
            with self.subTest(langs=langs, length=len(data)):
                result = self.call(data, langs)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, b"")
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            self.assertNotEqual(self.call(good, ["hin"], path).returncode, 0)
            (path / "hin.traineddata").write_bytes(b"wrong model")
            rejected = self.call(good, ["hin"], path)
            self.assertNotEqual(rejected.returncode, 0)
            self.assertEqual(rejected.stdout, b"")
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            (path / "hin.traineddata").symlink_to(Path(MODELS) / "hin.traineddata")
            self.assertNotEqual(self.call(good, ["hin"], path).returncode, 0)

    def test_blank_page_does_not_report_success(self):
        result = self.call(raster(Image.new("L", (300, 150), 255)), ["hin"])
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, b"")

    def test_cer_preserves_unicode_distinctions_and_counts_insertions(self):
        def score(gold, prediction):
            return evaluate([{"id": "x", "reference": gold, "prediction": prediction}])["cer_percent"]
        self.assertEqual(score("é", "e\u0301"), 0)
        self.assertEqual(score("अ", "अअअ"), 200)
        self.assertEqual(score("中文  文字", "中文\n文字"), 0)
        self.assertGreater(score("தமிழ்", "தமிழ்\u200c"), 0)
        self.assertEqual(score("你好", ""), 100)
        with self.assertRaises(ValueError):
            evaluate([{"id": "blank", "reference": "", "prediction": "x"}])
        with self.assertRaises(ValueError):
            evaluate([{"id": "x", "reference": "x", "prediction": "x"}] * 2)


if __name__ == "__main__":
    unittest.main()
