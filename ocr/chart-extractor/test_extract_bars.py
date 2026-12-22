import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from PIL import Image, ImageDraw, ImageFont

HERE = Path(__file__).parent
MODEL = Path(os.environ["RRJ_CHART_MODEL"])
FONT = "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"


def chart(labels=("Alpha", "Beta", "Gamma"), values=(25, 70, 90),
          ticks=(100, 75, 50, 25, 0), color=(25, 95, 170), bad=None):
    image = Image.new("RGB", (540, 400), "white")
    d = ImageDraw.Draw(image)
    font = ImageFont.truetype(FONT, 23)
    x, top, right, bottom = 110, 40, 510, 320
    d.line((x, top, x, bottom), fill="black")
    d.line((x-7, bottom, right-1, bottom), fill="black")
    for i, value in enumerate(ticks):
        y = top + i*70
        d.line((x-7, y, x, y), fill="black")
        d.text((x-14, y), str(value), font=font, anchor="rm", fill="black")
    for i, (label, value) in enumerate(zip(labels, values)):
        center = 190 + 120*i
        y = round(bottom-(value-ticks[-1])*280/(ticks[0]-ticks[-1]))
        d.rectangle((center-26, y, center+25, bottom-1), fill=color)
        d.text((center, bottom+23), label, font=font, anchor="mm", fill="black")
    if bad == "stack":
        d.rectangle((164, 250, 215, 270), fill="red")
    if bad == "floating":
        d.rectangle((164, 310, 215, 319), fill="white")
    if bad == "grid":
        d.line((111, 110, 509, 110), fill="black")
    out = io.BytesIO()
    image.save(out, format="PPM")
    return out.getvalue()


def run(data, model=MODEL):
    return subprocess.run([sys.executable, str(HERE/"extract_bars.py"), "--model", str(model)],
                          input=data, capture_output=True, timeout=60)


class ChartTests(unittest.TestCase):
    def test_actual_image_to_table(self):
        source = chart()
        result = run(source)
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        obj = json.loads(result.stdout)
        self.assertEqual(obj["raster_sha256"], hashlib.sha256(source).hexdigest())
        self.assertEqual(obj["plot_bbox"], [110, 40, 510, 320])
        self.assertEqual([r["label"] for r in obj["rows"]], ["Alpha", "Beta", "Gamma"])
        for row, truth in zip(obj["rows"], [25, 70, 90]):
            self.assertLessEqual(abs(row["value"]-truth), row["pixel_uncertainty"])
        self.assertIsNone(obj["numeric_axis_accuracy"])
        self.assertFalse(obj["axis_accuracy_sla_met"])
        self.assertTrue(obj["requires_review"])
        self.assertIn("Beta,70.0", obj["csv_table"])

    def test_nonzero_baseline_and_different_scale(self):
        result = run(chart(labels=("North","South","West"), values=(35,65,85),
                           ticks=(100,80,60,40,20), color=(170,90,25)))
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        rows = json.loads(result.stdout)["rows"]
        self.assertEqual([r["label"] for r in rows], ["North","South","West"])
        for row, truth in zip(rows, [35,65,85]):
            self.assertLessEqual(abs(row["value"]-truth), row["pixel_uncertainty"])

    def test_rejects_stacked_floating_and_grid(self):
        for bad in ("stack", "floating", "grid"):
            result = run(chart(bad=bad))
            self.assertNotEqual(result.returncode, 0, bad)
            self.assertEqual(result.stdout, b"")

    def test_rejects_inconsistent_axis(self):
        result = run(chart(ticks=(100,80,50,25,0)))
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, b"")

    def test_calibration_and_unsupported_category(self):
        from decimal import Decimal
        from extract_bars import calibrate
        with self.assertRaisesRegex(ValueError, "nonlinear"):
            calibrate([(10, Decimal(100)), (50, Decimal(90)), (90, Decimal(0))])
        result = run(chart(labels=("Alpha", "Two Words", "Gamma")))
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, b"")

    def test_invalid_image_and_model(self):
        with tempfile.TemporaryDirectory() as temp:
            bad = Path(temp)/"invalid"
            bad.write_bytes(b"invalid")
            for data, model in [(b"P6\n9999 9999\n255\n", MODEL),
                                (chart()+b"extra", MODEL), (chart(), bad)]:
                result = run(data, model)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, b"")


if __name__ == "__main__":
    unittest.main()
