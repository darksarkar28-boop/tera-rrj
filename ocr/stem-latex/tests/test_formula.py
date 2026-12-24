"""Actual formula-image decoding and independently checked symbolic results."""
from collections import Counter
import json
import math
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import numpy as np
from PIL import Image,ImageDraw,ImageFont

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from symbolic import analyze,tokenize
from recognize_formula import decode_ids,parse_pgm


def corpus_bleu(pairs):
    """Unsmoothed corpus BLEU-4 on the explicitly supported LaTeX token subset."""
    hits=[0]*4
    totals=[0]*4
    p_len=r_len=0
    for pred,reference in pairs:
        p,r=tokenize(pred),tokenize(reference)
        p_len+=len(p);r_len+=len(r)
        for n in range(1,5):
            pc=Counter(tuple(p[i:i+n]) for i in range(len(p)-n+1))
            rc=Counter(tuple(r[i:i+n]) for i in range(len(r)-n+1))
            hits[n-1]+=sum((pc&rc).values())
            totals[n-1]+=sum(pc.values())
    if not p_len or any(not h or not t for h,t in zip(hits,totals)):
        return 0.
    return math.exp(min(0.,1-r_len/p_len)+sum(math.log(h/t) for h,t in zip(hits,totals))/4)


def pgm(image):
    return f"P5\n{image.width} {image.height}\n255\n".encode()+image.tobytes()


def invoke(raw,models=None):
    return subprocess.run([sys.executable,str(ROOT/"recognize_formula.py"),"--models",
                           str(models or os.environ["F49_MODELS"])],
                          input=raw,capture_output=True,timeout=100)


class FormulaTests(unittest.TestCase):
    def test_exact_symbolic_identity_and_reference(self):
        self.assertTrue(analyze(r"\frac{2x+4}{2}=x+2")["formal_identity"])
        self.assertFalse(analyze("x+2=5")["formal_identity"])
        self.assertTrue(analyze(r"(x+y)^2",r"x^{2}+2xy+y^2")["reference_match"])
        self.assertTrue(analyze(r"\sqrt{4}+\frac{3}{2}","3.5")["reference_match"])
        self.assertTrue(analyze(r"\left(x+1\right)^{2}","x^2+2x+1")["reference_match"])
        self.assertFalse(analyze("-x^2","(-x)^2")["reference_match"])
        self.assertTrue(analyze("x=2","2=x")["reference_match"])
        self.assertFalse(analyze("x=2","2x=4")["reference_match"])
        self.assertFalse(analyze("x^2","x^3")["reference_match"])
        self.assertFalse(analyze("x+1")["source_accuracy_verified"])

    def test_unsupported_and_ambiguous_syntax_fail_closed(self):
        for raw in (r"\input{foo}",r"\write18{test}",r"\frac{x}{x}",r"\sqrt{x}",
                    r"\sqrt{2}",r"\frac{1}{0}",r"\left(x+1)",r"\right)",
                    "x^999","x^{-1}","0^0","(x+y)^8*(x+y)^8",
                    "a+b+c+d+e", "x+", "x==2", "1/2x", "1 2","x2",
                    "("*18+"x"+")"*18, "1"*20, "x"+"+x"*130):
            with self.subTest(raw=raw),self.assertRaises(ValueError):
                analyze(raw)
        cmd=[sys.executable,str(ROOT/"symbolic.py")]
        for raw in (b'{"latex":"x","latex":"y"}',b'{"latex":"x","reference":null}',
                    b'{"latex":"x","bleu_score":1}',b'{"latex":"x"}'+b" "*10000):
            r=subprocess.run(cmd,input=raw,capture_output=True,timeout=10)
            self.assertNotEqual(r.returncode,0);self.assertEqual(r.stdout,b"")

    def test_real_formula_model_on_generated_equations(self):
        font=ImageFont.truetype("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",56)
        small=ImageFont.truetype("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",33)
        linear=Image.new("L",(400,120),255)
        ImageDraw.Draw(linear).text((10,15),"x + 2 = 5",font=font,fill=0)
        fraction=Image.new("L",(400,150),255);d=ImageDraw.Draw(fraction)
        d.text((30,0),"x + 2",font=font,fill=0)
        d.line((23,65,200,65),fill=0,width=4)
        d.text((96,69),"2",font=font,fill=0)
        power=Image.new("L",(340,120),255);d=ImageDraw.Draw(power)
        d.text((15,30),"x",font=font,fill=0)
        d.text((51,8),"2",font=small,fill=0)
        d.text((76,30),"+ 1",font=font,fill=0)
        pairs=[]
        for im,gold in [(linear,"x+2=5"),(fraction,r"\frac{x+2}{2}"),(power,"x^{2}+1")]:
            r=invoke(pgm(im))
            self.assertEqual(r.returncode,0,r.stderr)
            out=json.loads(r.stdout)
            self.assertEqual(out["engine"],"PP-FormulaNet-S_paddle_cpu")
            self.assertTrue(out["review_required"])
            self.assertFalse(out["sla_met"])
            self.assertIsNone(out["bleu_score"])
            self.assertIsNotNone(out["symbolic"])
            self.assertTrue(analyze(out["latex_untrusted"],gold)["reference_match"])
            pairs.append((out["latex_untrusted"],gold))
        exact=sum(tokenize(p)==tokenize(r) for p,r in pairs)
        bleu=corpus_bleu(pairs)
        self.assertEqual(exact,3)
        self.assertAlmostEqual(bleu,1.)
        print("Synthetic rendered-formula smoke:",json.dumps({"cases":3,"exact_tokens":exact,"bleu4":bleu}))

    def test_corrupted_model_and_invalid_or_blank_raster(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d)/"inference.json").write_bytes(b"invalid")
            im=Image.new("L",(64,40),255);ImageDraw.Draw(im).line((4,4,40,32),fill=0,width=3)
            r=invoke(pgm(im),models=d)
            self.assertNotEqual(r.returncode,0);self.assertEqual(r.stdout,b"")
        for raw in (b"P5\n10 10\n255\nshort",b"P5\n99999 99999\n255\n"):
            with self.assertRaises(ValueError):parse_pgm(raw)
            r=invoke(raw);self.assertNotEqual(r.returncode,0);self.assertEqual(r.stdout,b"")
        r=invoke(pgm(Image.new("L",(100,100),255)))
        self.assertNotEqual(r.returncode,0);self.assertEqual(r.stdout,b"")

    def test_decoder_rejects_truncation_and_unknown_tokens(self):
        class Stub:
            def get_vocab_size(self):return 10
            def decode(self,ids,**kwargs):return "x"
        for ids in ([0,4],[0,3,2],[0,11,2],[0,4,1,2],[0,2]):
            with self.assertRaises(ValueError):decode_ids(np.array([ids]),Stub())
        self.assertEqual(decode_ids(np.array([[0,4,2,9,2]]),Stub()),("x",1))
        self.assertLess(corpus_bleu([("x+2=5","x+2=6")]),1.)


if __name__=="__main__":
    unittest.main()
