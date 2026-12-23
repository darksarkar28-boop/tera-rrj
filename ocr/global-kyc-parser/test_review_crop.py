"""Only ICAO's published fictional sample and synthetic blank crops."""
import io
import json
import os
import subprocess
import sys
import unittest
from pathlib import Path
from PIL import Image, ImageDraw, ImageFont

HERE = Path(__file__).resolve().parent
WORKER = os.environ.get("KYC_WORKER", str(HERE / "target/debug/kyc-pixel-review"))
# ICAO 9303 Part 4 Appendix B fictional example; not a real person's identity.
UPPER = "P<UTOERIKSSON<<ANNA<MARIA".ljust(44, "<")
LOWER = "L898902C36UTO7408122F1204159ZE184226B<<<<<10"
FONT = "/usr/share/texmf/fonts/opentype/public/lm/lmmonoslant10-regular.otf"


def raster(upper, lower):
    im = Image.new("L", (1500, 190), 255)
    draw = ImageDraw.Draw(im)
    font = ImageFont.truetype(FONT, 44)
    draw.text((30, 10), upper, font=font, fill=0)
    draw.text((30, 100), lower, font=font, fill=0)
    output = io.BytesIO()
    im.save(output, format="PPM")
    return output.getvalue()


def run(data, mode="mrz"):
    return subprocess.run([sys.executable, str(HERE / "review_crop.py"), "--worker", WORKER, "--mode", mode],
                          input=data, capture_output=True)


class ReviewTests(unittest.TestCase):
    def test_actual_fictional_mrz_crop(self):
        result = run(raster(UPPER, LOWER))
        self.assertEqual(result.returncode, 0)
        out = json.loads(result.stdout)
        self.assertTrue(out["td3_grammar_and_checksums_match"])
        self.assertNotEqual(out["expiry_review"], "not_expired_by_window")
        self.assertFalse(out["kyc_approved"])
        self.assertFalse(out["authenticity_verified"])
        self.assertNotIn(b"ERIKSSON", result.stdout + result.stderr)
        self.assertNotIn(b"L898902C3", result.stdout + result.stderr)
        print("actual fictional MRZ image: grammar and checksums matched; no identity approval")

    def test_corrupted_mrz_image_rejected(self):
        corrupted = LOWER[:9] + "7" + LOWER[10:]
        out = json.loads(run(raster(UPPER, corrupted)).stdout)
        self.assertFalse(out["td3_grammar_and_checksums_match"])
        self.assertFalse(out["kyc_approved"])
        self.assertEqual(out["expiry_review"], "uncertain")

    def test_blank_and_malformed_crop_fail_closed(self):
        empty = b"P5\n64 64\n255\n" + bytes([255])*4096
        out = json.loads(run(empty).stdout)
        self.assertEqual(out["quality"]["quality_review"], "insufficient_pixel_detail")
        self.assertFalse(out["td3_grammar_and_checksums_match"])
        out = json.loads(run(empty, "qr").stdout)
        self.assertFalse(out["qr_payload_decoded"])
        bad = run(b"P5\n9999 9999\n255\n")
        self.assertEqual(bad.returncode, 2)
        self.assertEqual(bad.stdout, b"")


if __name__ == "__main__":
    unittest.main()
