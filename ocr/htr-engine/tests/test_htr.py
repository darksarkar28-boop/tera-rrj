"""Actual official CPU model on synthetic cursive lines; no customer documents."""
import itertools
import json
import math
import os
from pathlib import Path
import random
import subprocess
import sys
import tempfile
import unittest

import numpy as np
from PIL import Image,ImageDraw,ImageFont,ImageFilter

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from recognize_htr import ctc_log_mass, load_lexicon, parse_pgm, suggest, word_error

FONT_SHA="21808625578fe8d8cd10cb684be546dca077b27cd03a53a2f1ec11dc743c924c"


def pgm(image):
    return f"P5\n{image.width} {image.height}\n255\n".encode()+image.tobytes()


def image(text):
    font=ImageFont.truetype(os.environ["F48_CURSIVE_FONT"],56)
    im=Image.new("L",(600,100),255)
    ImageDraw.Draw(im).text((12,9),text,font=font,fill=0)
    return im


def invoke(raw,domain="rural_form",models=None,lexicon=None):
    command=[sys.executable,str(ROOT/"recognize_htr.py"),"--models",
             str(models or os.environ["F48_MODELS"]),"--domain",domain]
    if lexicon:
        command.extend(["--lexicon",str(lexicon)])
    return subprocess.run(command,input=raw,capture_output=True,timeout=40)


def result(raw,domain="rural_form",**kwargs):
    out=invoke(raw,domain,**kwargs)
    if out.returncode:
        raise AssertionError(out.stderr)
    return json.loads(out.stdout)


class HtrTests(unittest.TestCase):
    def test_actual_cursive_generated_lines_and_independent_wer(self):
        import hashlib
        self.assertEqual(hashlib.sha256(Path(os.environ["F48_CURSIVE_FONT"]).read_bytes()).hexdigest(),FONT_SHA)
        edits=words=0
        fixtures=[("Review required","clinical_rx"),("Signed form","legal_signed"),
                  ("Village record","rural_form"),("Name and date","rural_form")]
        for gold,domain in fixtures:
            out=result(pgm(image(gold)),domain)
            self.assertEqual(out["engine"],"PP-OCRv5_server_rec_onnx_cpu")
            self.assertIsNone(out["wer_percent"])
            self.assertFalse(out["sla_met"])
            self.assertGreaterEqual(out["mean_token_probability"],0)
            if domain!="rural_form":
                self.assertTrue(out["review_required"])
            e,n=word_error(gold,out["text"] or "")
            edits+=e;words+=n
        self.assertEqual((edits,words),(0,9))
        print("Synthetic cursive-font smoke:",json.dumps({"lines":4,"word_edits":edits,"reference_words":words,"wer":edits/words}))

    def test_uncertain_scribble_and_blank_not_certified(self):
        im=Image.new("L",(520,90),255)
        r=random.Random(99)
        ImageDraw.Draw(im).line([(15+i*15,r.randrange(15,75)) for i in range(30)],fill=90,width=3)
        out=result(pgm(im))
        self.assertTrue(out["review_required"])
        self.assertLess(out["mean_token_probability"],.75)
        self.assertFalse(out["sla_met"])
        for blank in [Image.new("L",(150,48),255),image("Review required").filter(ImageFilter.GaussianBlur(12))]:
            out=result(pgm(blank))
            self.assertTrue(out["review_required"])
            self.assertFalse(out["sla_met"])

    def test_reject_invalid_raster_model_and_lexicon(self):
        for raw in [b"P5\n10 10\n255\nshort",b"P5\n99999 99999\n255\n",
                    b"P5\n08 10\n255\n"+b"x"*80]:
            with self.assertRaises(ValueError):
                parse_pgm(raw)
            out=invoke(raw)
            self.assertNotEqual(out.returncode,0)
            self.assertEqual(out.stdout,b"")
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)
            (p/"inference.onnx").write_bytes(b"corrupt")
            (p/"inference.yml").symlink_to(Path(os.environ["F48_MODELS"])/"inference.yml")
            out=invoke(pgm(image("Signed form")),models=p)
            self.assertNotEqual(out.returncode,0);self.assertEqual(out.stdout,b"")
            lex=p/"lex.json";lex.write_text('["duplicate","duplicate"]')
            with self.assertRaises(ValueError):load_lexicon(lex)
            lex.write_text('["Signed farm"]')
            out=result(pgm(image("Signed form")),"legal_signed",lexicon=lex)
            self.assertEqual(out["text"],"Signed form")
            self.assertTrue(out["review_required"])

    def test_exact_ctc_mass_against_exhaustive_paths_and_suggestions(self):
        probs=np.array([[.3,.6,.1],[.5,.4,.1],[.3,.5,.2]],dtype=float)
        for target in [(1,),(1,1),(1,2),(2,1)]:
            expected=0.
            for path in itertools.product(range(3),repeat=3):
                collapse=tuple(t for i,t in enumerate(path) if t and (i==0 or t!=path[i-1]))
                if collapse==target:
                    expected+=math.prod(probs[i,t] for i,t in enumerate(path))
            self.assertAlmostEqual(math.exp(ctc_log_mass(probs,target)),expected)
        # Greedy blank, then a. Two near-equal b paths have more total
        # mass than a; it can be surfaced for review, not replace text.
        probs=np.array([[.4,.2,.4],[.3,.36,.34]],dtype=float)
        self.assertEqual(suggest(probs,["","a","b"],[1],"a",["b"]),"b")
        self.assertIsNone(suggest(probs,["","a","b"],[1],"a",["bbbbbb"]))

    def test_wer_counts_insertions_and_not_caller_sla(self):
        self.assertEqual(word_error("a b","a c extra"),(2,2))
        self.assertEqual(word_error("a","a b c"),(2,1))
        with self.assertRaises(ValueError):word_error("","a")


if __name__=="__main__":
    unittest.main()
