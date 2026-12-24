"""Synthetic, independent text fixture and CLI boundary tests."""
import io
import json
import os
import subprocess
import unittest
from pathlib import Path
from PIL import Image, ImageDraw, ImageFont

HERE = Path(__file__).resolve().parent
BIN = os.environ.get("ENHANCER_BIN",str(HERE/"target/release/enhance-pgm"))
TEXT = [
    "The sample contains eight lines of text.",
    "Local OCR reads grayscale document pages.",
    "A clean scan retains fine letter details.",
    "Shadows reduce contrast across the page.",
    "Document boundaries must remain intact.",
    "No private document data enters this test.",
    "Every line of this fixture is synthetic.",
    "Pixel coordinates refer to the source."
]


def pgm(im):
    out=io.BytesIO()
    im.save(out,format="PPM")
    return out.getvalue()


def fixture():
    w,h=1200,850
    im=Image.new("L",(w,h),245)
    f=ImageFont.truetype("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",35)
    draw=ImageDraw.Draw(im)
    for i,line in enumerate(TEXT):
        draw.text((75,90+i*81),line,font=f,fill=28)
    im=im.rotate(-5,resample=Image.Resampling.BILINEAR,fillcolor=245)
    # Independent illumination profile (dark left, bright right).
    data=bytearray(im.tobytes())
    for y in range(h):
        for x in range(w):
            data[y*w+x]=round(data[y*w+x]*(0.40+0.60*x/(w-1)))
    return Image.frombytes("L",(w,h),bytes(data))


def run(data,*args):
    return subprocess.run([BIN,*args],input=data,capture_output=True)


def ocr(data):
    proc=subprocess.run(["/usr/bin/tesseract","stdin","stdout","-l","eng","--psm","6"],input=data,
                        capture_output=True,check=True,timeout=30)
    return " ".join(proc.stdout.decode().split())


def edit_distance(a,b):
    previous=list(range(len(b)+1))
    for i,x in enumerate(a,1):
        current=[i]
        for j,y in enumerate(b,1):
            current.append(min(current[-1]+1,previous[j]+1,previous[j-1]+(x!=y)))
        previous=current
    return previous[-1]


class EnhancementTests(unittest.TestCase):
    def test_real_cli_ocr_fixture(self):
        original=pgm(fixture())
        proc=run(original)
        self.assertEqual(proc.returncode,0,proc.stderr.decode())
        meta=json.loads(proc.stderr)
        out=Image.open(io.BytesIO(proc.stdout))
        self.assertEqual(out.mode,"L")
        self.assertEqual(out.size,tuple(meta["ocr_size_px"]))
        self.assertTrue(meta["illumination_applied"])
        self.assertAlmostEqual(meta["skew_degrees"],5,delta=0.65)
        self.assertGreater(len(set(out.tobytes())),100)
        self.assertIsNotNone(meta["source_from_ocr"])
        self.assertFalse(meta["representative_accuracy_verified"])
        reference=" ".join(TEXT)
        before,after=ocr(original),ocr(proc.stdout)
        baseline=edit_distance(reference,before)
        enhanced=edit_distance(reference,after)
        print(f"synthetic scan OCR CER before {baseline}/{len(reference)}={baseline/len(reference):.4f}; "
              f"after {enhanced}/{len(reference)}={enhanced/len(reference):.4f}; "
              f"pixel processing {meta['pixels_elapsed_ms']:.3f}ms")
        # This is an observed smoke benchmark, not a universal improvement gate.
        self.assertLess(enhanced,len(reference)//4)
        self.assertLessEqual(enhanced,baseline+3)

    def test_bad_input_stdout_empty(self):
        for data in (b"P6\n64 64\n255\n",b"P5\n64 64\n65535\n",b"P5\n9999 9999\n255\n"):
            proc=run(data)
            self.assertEqual(proc.returncode,2)
            self.assertEqual(proc.stdout,b"")

    def test_plain_grayscale_passthrough(self):
        source=pgm(Image.new("L",(128,128),127))
        proc=run(source,"--dewarp-2d")
        self.assertEqual(proc.returncode,0)
        self.assertEqual(proc.stdout,source)
        report=json.loads(proc.stderr)
        self.assertIsNone(report["curl_inverse"])
        self.assertEqual(report["source_blake3"],report["output_blake3"])


if __name__=="__main__":
    unittest.main()
