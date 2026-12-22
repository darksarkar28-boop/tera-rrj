"""Exact CTC mass checks and optional lexicon operation through real OCR."""
import itertools
import json
import math
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import numpy as np

from test_local_recognition import ROOT, NOTO, render
from test_pdf_recognition import pdf_fixture
from ctc_lexicon import load_lexicon, sequence_log_mass, rescore, token_paths

MODELS = os.environ.get("RRJ_ONNX_MODELS")
TESSDATA = os.environ.get("RRJ_TESSDATA_DIR")


class LexiconTests(unittest.TestCase):
    def test_forward_mass_matches_exhaustive_alignment_including_repeat_and_blank(self):
        probs = np.array([[.4,.35,.25],[.3,.5,.2],[.2,.4,.4],[.3,.2,.5]])
        exact = {}
        for alignment in itertools.product(range(3), repeat=len(probs)):
            path = tuple(t for i,t in enumerate(alignment)
                         if t and (i==0 or t!=alignment[i-1]))
            mass = math.prod(probs[i,t] for i,t in enumerate(alignment))
            exact[path] = exact.get(path,0.) + mass
        for path,mass in exact.items():
            self.assertAlmostEqual(math.exp(sequence_log_mass(np.log(probs),path)),mass,places=12)
        self.assertEqual(sequence_log_mass(np.log(probs),(1,1,1)), -math.inf)

    def test_real_ctc_beam_selects_better_alignment_and_never_forces_wrong_word(self):
        probs = np.array([[.35,.36,.29],[.35,.29,.36]])
        tokens, status = rescore(probs,["","क","ख"],(1,2),["क"])
        self.assertEqual((tokens,status),((1,),"lexicon_rescored"))
        strong = np.array([[.01,.98,.01],[.01,.01,.98]])
        self.assertEqual(rescore(strong,["","क","ख"],(1,2),["क"]),((1,2),"greedy_retained"))
        repeat = np.array([[.1,.9,0],[.9,.1,0],[.1,.9,0]])
        self.assertEqual(rescore(repeat,["","क","ख"],(1,1),["कक"]),((1,1),"greedy_retained"))
        self.assertEqual(token_paths(["कख"],["","क","ख","कख"]),set())
        self.assertEqual(token_paths(["कख"],["","क","ख"]),{(1,2)})

    def test_invalid_lexicon_files_fail_closed(self):
        with tempfile.TemporaryDirectory() as folder:
            p = Path(folder)/"lexicon.json"
            for bad in [{}, [], ["x","x"], [" x"], ["\u0000"], ["x"*129], ["x"]*65]:
                p.write_text(json.dumps(bad))
                with self.assertRaises(ValueError):
                    load_lexicon(p)
            p.write_text(json.dumps(["भारत","தமிழ்"],ensure_ascii=False))
            self.assertEqual(load_lexicon(p),["भारत","தமிழ்"])
            q = Path(folder)/"symlink"
            q.symlink_to(p)
            with self.assertRaises(OSError):
                load_lexicon(q)

    def test_actual_pinned_inference_with_optional_lexicon(self):
        self.assertTrue(MODELS and TESSDATA)
        font = NOTO/"NotoSansDevanagari-Regular.ttf"
        source = render("भारत महान है",font,64)
        command = [sys.executable,str(ROOT/"recognize_line.py"),"--onnx-models",MODELS,
                   "--models",TESSDATA,"--language","hin"]
        baseline = subprocess.run(command,input=source,capture_output=True,timeout=60)
        self.assertEqual(baseline.returncode,0,baseline.stderr)
        original = json.loads(baseline.stdout)
        self.assertEqual(original["text"],"भारत महान है")
        self.assertEqual(original["lexicon_status"],"not_requested")
        with tempfile.TemporaryDirectory() as folder:
            p = Path(folder)/"lexicon.json"
            p.write_text(json.dumps(["भारत महान है","भारत महान था"],ensure_ascii=False))
            response = subprocess.run(command+["--lexicon",str(p)],input=source,capture_output=True,timeout=60)
            self.assertEqual(response.returncode,0,response.stderr)
            result = json.loads(response.stdout)
            self.assertEqual(result["text"],original["text"])
            self.assertEqual(result["lexicon_status"],"greedy_retained")
            p.write_text(json.dumps(["भारत महान था"],ensure_ascii=False))
            wrong = subprocess.run(command+["--lexicon",str(p)],input=source,capture_output=True,timeout=60)
            self.assertEqual(wrong.returncode,0,wrong.stderr)
            self.assertEqual(json.loads(wrong.stdout)["text"],original["text"])
            p.write_text("{}")
            invalid = subprocess.run(command+["--lexicon",str(p)],input=source,capture_output=True,timeout=60)
            self.assertNotEqual(invalid.returncode,0)
            self.assertEqual(invalid.stdout,b"")


    def test_optional_lexicon_propagates_to_pdf_and_fallback(self):
        self.assertTrue(MODELS and TESSDATA)
        pdf, texts = pdf_fixture()
        with tempfile.TemporaryDirectory() as folder:
            p = Path(folder)/"lexicon.json"
            p.write_text(json.dumps(texts,ensure_ascii=False))
            command = [sys.executable,str(ROOT/"recognize_pdf.py"),"--onnx-models",MODELS,
                       "--models",TESSDATA,"--language","hin","--first-page","1",
                       "--last-page","2","--lexicon",str(p)]
            response = subprocess.run(command,input=pdf,capture_output=True,timeout=195)
            self.assertEqual(response.returncode,0,response.stderr)
            pages = json.loads(response.stdout)["pages"]
            self.assertEqual([page["text"] for page in pages],texts)
            self.assertTrue(all(page["lines"][0]["lexicon_status"]=="greedy_retained" for page in pages))
            command = [sys.executable,str(ROOT/"recognize_line.py"),"--onnx-models",MODELS,
                       "--models",TESSDATA,"--language","pan","--lexicon",str(p)]
            source = render("ਪੰਜਾਬੀ ਭਾਸ਼ਾ",NOTO/"NotoSansGurmukhi-Regular.ttf",64)
            response = subprocess.run(command,input=source,capture_output=True,timeout=60)
            self.assertEqual(response.returncode,0,response.stderr)
            self.assertEqual(json.loads(response.stdout)["lexicon_status"],"not_applied_fallback")


if __name__ == "__main__":
    unittest.main()
