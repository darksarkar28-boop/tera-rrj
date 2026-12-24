"""Exercise real page detector, source boxes, recognition and conservative layout."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from PIL import Image, ImageDraw, ImageFont

from test_local_recognition import ROOT, NOTO, CJK, raster
from cer import evaluate
from recognize_page import merge_lines, DETECTOR

MODELS=os.environ.get("RRJ_ONNX_MODELS")
TESSDATA=os.environ.get("RRJ_TESSDATA_DIR")


def make_page(entries, size=(1100,650)):
    page=Image.new("L",size,255)
    draw=ImageDraw.Draw(page)
    boxes=[]
    for i,(text,font_file) in enumerate(entries):
        font=ImageFont.truetype(str(font_file),64,layout_engine=ImageFont.Layout.RAQM)
        position=(80+i*30,60+i*170)
        boxes.append(draw.textbbox(position,text,font=font))
        draw.text(position,text,font=font,fill=0)
    return raster(page),boxes


def iou(a,b):
    x=max(a[0],b[0]); y=max(a[1],b[1])
    overlap=max(0,min(a[2],b[2])-x)*max(0,min(a[3],b[3])-y)
    return overlap/((a[2]-a[0])*(a[3]-a[1])+(b[2]-b[0])*(b[3]-b[1])-overlap)


class OnnxPageTests(unittest.TestCase):
    def call(self,image,langs,models=MODELS):
        self.assertTrue(models and TESSDATA)
        args=[sys.executable,str(ROOT/"recognize_page.py"),"--onnx-models",str(models),
              "--models",str(TESSDATA)]
        for lang in langs:
            args.extend(["--language",lang])
        return subprocess.run(args,input=image,capture_output=True,timeout=90)

    def test_actual_multiline_pages_with_independent_gold_boxes_and_text(self):
        hindi=NOTO/"NotoSansDevanagari-Regular.ttf"
        punjabi=NOTO/"NotoSansGurmukhi-Regular.ttf"
        cases=[
            (["hin"],[("भारत का संविधान",hindi),("नमस्ते दुनिया",hindi),("भारत महान है",hindi)]),
            (["chi_sim","jpn","eng"],[("中文文字识别",CJK),("日本語の文章です",CJK),
                                    ("Invoice 123",NOTO/"NotoSans-Regular.ttf")]),
            (["pan"],[("ਪੰਜਾਬੀ ਭਾਸ਼ਾ",punjabi),("ਸਤਿ ਸ੍ਰੀ ਅਕਾਲ",punjabi)]),
        ]
        samples=[]
        overlaps=[]
        for languages,entries in cases:
            data,gold_boxes=make_page(entries)
            response=self.call(data,languages)
            self.assertEqual(response.returncode,0,response.stderr)
            result=json.loads(response.stdout)
            self.assertEqual(result["detector"],DETECTOR)
            self.assertEqual((result["source_width"],result["source_height"]),(1100,650))
            self.assertEqual(len(result["lines"]),len(entries))
            for i,(line,(gold,_),gold_box) in enumerate(zip(result["lines"],entries,gold_boxes)):
                self.assertLessEqual(evaluate([{"id":"line","reference":gold,"prediction":line["text"]}])["cer_percent"],25)
                overlap=iou(line["bbox_xyxy"],gold_box)
                self.assertGreaterEqual(overlap,.45)
                overlaps.append(overlap)
                if languages==["pan"]:
                    self.assertEqual(line["engine"],"tesseract_lstm_cpu_fallback")
                else:
                    self.assertTrue(line["engine"].endswith("_onnx_cpu"))
                    self.assertIsNone(line["fallback_reason"])
                samples.append({"id":languages[0]+str(i),"reference":gold,"prediction":line["text"]})
            self.assertEqual(result["text"],"\n".join(line["text"] for line in result["lines"]))
        report=evaluate(samples)
        self.assertEqual(report["count"],8)
        print("Synthetic page line CER:",json.dumps(report,ensure_ascii=False),
              "mean_box_iou",sum(overlaps)/len(overlaps),flush=True)

    def test_layout_and_detector_failures_never_emit_partial_text(self):
        font=ImageFont.truetype(str(NOTO/"NotoSans-Regular.ttf"),64)
        page=Image.new("L",(1400,500),255)
        draw=ImageDraw.Draw(page)
        draw.text((65,70),"Left",font=font,fill=0)
        draw.text((1040,70),"Right",font=font,fill=0)
        for data,langs in [(raster(page),["eng"]),(raster(Image.new("L",(400,300),255)),["hin"]),
                          (b"bad",["hin"]),(raster(page),["eng","eng"])]:
            rejected=self.call(data,langs)
            self.assertNotEqual(rejected.returncode,0)
            self.assertEqual(rejected.stdout,b"")
        good,_=make_page([("भारत का संविधान",NOTO/"NotoSansDevanagari-Regular.ttf")])
        with tempfile.TemporaryDirectory() as d:
            missing=self.call(good,["hin"],d)
            self.assertNotEqual(missing.returncode,0)
            self.assertEqual(missing.stdout,b"")
            directory=Path(d)/DETECTOR
            directory.mkdir()
            (directory/"inference.onnx").write_bytes(b"wrong")
            (directory/"inference.yml").write_bytes(b"wrong")
            bad=self.call(good,["hin"],d)
            self.assertNotEqual(bad.returncode,0)
            self.assertEqual(bad.stdout,b"")

    def test_bounded_geometry_rejects_columns_and_excess_rows(self):
        self.assertEqual(merge_lines([(12,10,100,32),(110,11,180,31),(10,60,200,80)],220,120),
                         [(12,10,180,32),(10,60,200,80)])
        for boxes,w,h in [([(5,5,40,20),(150,5,200,20)],220,100),
                          ([(10,i*30,80,i*30+20) for i in range(13)],100,500),
                          ([(0,0,5,50)],100,100)]:
            with self.assertRaises(ValueError):
                merge_lines(boxes,w,h)


if __name__=="__main__":
    unittest.main()
